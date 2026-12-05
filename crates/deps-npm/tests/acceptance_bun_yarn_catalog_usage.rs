//! Acceptance tests (tester-owned) for #2328: Bun and Yarn catalog hover displays
//! `"Used by N workspace package(s)"` / `"Not referenced by any workspace package"`, omits the
//! usage line for shadowed top-level Bun entries, bounds `workspaces` JSON glob arrays, and
//! immediately invalidates Yarn catalog usage cache when sibling `package.json` changes.

#![cfg(feature = "lsp-responses")]
#![expect(clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;

use deps_core::ecosystem::Ecosystem;
use deps_core::lsp_helpers::VersionData;
use deps_core::tower_lsp_server::ls_types::Position;
use deps_core::{FreshnessSettings, HttpCache};
use deps_npm::NpmEcosystem;
use url::Url;

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().expect("parent dir")).expect("mkdir");
    std::fs::write(path, content).expect("write file");
}

fn position_of(content: &str, needle: &str) -> Position {
    let (line, text) = content
        .lines()
        .enumerate()
        .find(|(_, line)| line.contains(needle))
        .expect("needle line");
    let col = text.find(needle).expect("needle col");
    let utf16_col = text.get(..col).expect("slice").encode_utf16().count();
    Position::new(
        u32::try_from(line).expect("line fits"),
        u32::try_from(utf16_col).expect("col fits"),
    )
}

async fn hover_markdown(
    ecosystem: &Arc<NpmEcosystem>,
    path: &Path,
    content: &str,
    needle: &str,
) -> String {
    let uri = Url::from_file_path(path).expect("file uri");
    let manifest = Arc::clone(ecosystem)
        .parse_manifest(content, &uri)
        .await
        .expect("parse manifest");
    let cached = HashMap::new();
    let resolved = HashMap::new();
    let hover = manifest
        .generate_hover(
            position_of(content, needle),
            VersionData::new(&cached, &resolved),
            FreshnessSettings::default(),
        )
        .await
        .expect("hover expected");
    hover.markdown().to_owned()
}

#[tokio::test]
async fn bun_workspaces_catalog_hover_shows_usage_counts() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");

    let root_pkg = r#"{
  "name": "fx-bun",
  "workspaces": {
    "packages": ["packages/*"],
    "catalog": {"left-pad": "1.0.0"},
    "catalogs": {"legacy": {"lodash": "4.17.0"}}
  }
}"#;
    write(&root.join("package.json"), root_pkg);
    write(
        &root.join("packages/a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );
    write(
        &root.join("packages/b/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );

    let ecosystem = Arc::new(NpmEcosystem::new(Arc::new(HttpCache::new())));
    let left_pad_hover =
        hover_markdown(&ecosystem, &root.join("package.json"), root_pkg, "left-pad").await;
    assert!(
        left_pad_hover.contains("**Used by** 2 workspace packages"),
        "expected Bun catalog usage count 2, got:\n{left_pad_hover}"
    );

    let lodash_hover =
        hover_markdown(&ecosystem, &root.join("package.json"), root_pkg, "lodash").await;
    assert!(
        lodash_hover.contains("Not referenced by any workspace package"),
        "expected Bun unreferenced catalog line, got:\n{lodash_hover}"
    );
}

#[tokio::test]
async fn bun_top_level_catalog_hover_scans_root_and_omits_usage_when_shadowed() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");

    let unshadowed = r#"{
  "name": "fx-top",
  "catalog": {"left-pad": "1.0.0"},
  "dependencies": {"left-pad": "catalog:"}
}"#;
    write(&root.join("package.json"), unshadowed);
    let ecosystem = Arc::new(NpmEcosystem::new(Arc::new(HttpCache::new())));
    let top_hover =
        hover_markdown(&ecosystem, &root.join("package.json"), unshadowed, "1.0.0").await;
    assert!(
        top_hover.contains("**Used by** 1 workspace package"),
        "top-level Bun catalog without workspaces must count root self-reference:\n{top_hover}"
    );

    let dir2 = tempfile::tempdir().expect("tempdir2");
    let root2 = dir2.path().canonicalize().expect("canonical2");
    let shadowed = r#"{
  "name": "fx-shadowed",
  "workspaces": {
    "packages": ["packages/*"],
    "catalog": {"react": "^18.0.0"}
  },
  "catalog": {"left-pad": "1.0.0"}
}"#;
    write(&root2.join("package.json"), shadowed);
    write(
        &root2.join("packages/a/package.json"),
        r#"{"dependencies":{"react":"catalog:","left-pad":"catalog:"}}"#,
    );

    let active_hover =
        hover_markdown(&ecosystem, &root2.join("package.json"), shadowed, "react").await;
    assert!(
        active_hover.contains("**Used by** 1 workspace package"),
        "active workspaces.catalog entry must show usage:\n{active_hover}"
    );

    let shadowed_hover = hover_markdown(
        &ecosystem,
        &root2.join("package.json"),
        shadowed,
        "left-pad",
    )
    .await;
    assert!(
        !shadowed_hover.contains("Used by") && !shadowed_hover.contains("Not referenced"),
        "shadowed top-level Bun catalog entry must omit usage line:\n{shadowed_hover}"
    );
}

#[tokio::test]
async fn yarn_rc_hover_reads_sibling_package_json_and_invalidates_immediately_on_edit() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");

    let yarn_rc = "catalog:\n  left-pad: 1.0.0\n";
    write(&root.join(".yarnrc.yml"), yarn_rc);
    write(
        &root.join("package.json"),
        r#"{"workspaces":["packages/*"]}"#,
    );
    write(
        &root.join("packages/a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );
    write(
        &root.join("apps/web/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );

    let ecosystem = Arc::new(NpmEcosystem::new(Arc::new(HttpCache::new())));
    let first_hover =
        hover_markdown(&ecosystem, &root.join(".yarnrc.yml"), yarn_rc, "left-pad").await;
    assert!(
        first_hover.contains("**Used by** 1 workspace package"),
        "expected initial Yarn usage count 1, got:\n{first_hover}"
    );

    // Edit sibling package.json to include apps/* -> FileStamp must invalidate cache immediately.
    write(
        &root.join("package.json"),
        r#"{"workspaces":["packages/*","apps/*"]}"#,
    );
    let second_hover =
        hover_markdown(&ecosystem, &root.join(".yarnrc.yml"), yarn_rc, "left-pad").await;
    assert!(
        second_hover.contains("**Used by** 2 workspace packages"),
        "expected immediate invalidation to usage count 2, got:\n{second_hover}"
    );

    // Missing sibling package.json degrades cleanly to unreferenced.
    let dir_missing = tempfile::tempdir().expect("tempdir missing");
    let root_missing = dir_missing
        .path()
        .canonicalize()
        .expect("canonical missing");
    write(&root_missing.join(".yarnrc.yml"), yarn_rc);
    let missing_hover = hover_markdown(
        &ecosystem,
        &root_missing.join(".yarnrc.yml"),
        yarn_rc,
        "left-pad",
    )
    .await;
    assert!(
        missing_hover.contains("Not referenced by any workspace package"),
        "missing sibling package.json must degrade to 0 references:\n{missing_hover}"
    );
}

#[tokio::test]
async fn bun_workspaces_glob_array_is_bounded_and_still_counts_within_bound() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");

    let mut globs = String::from("\"packages/a\"");
    for i in 0..1200 {
        write!(globs, ",\"extra/pkg-{i}\"").expect("write");
    }
    let root_pkg = format!(
        r#"{{"name":"bounded","workspaces":{{"packages":[{globs}],"catalog":{{"left-pad":"1.0.0"}}}}}}"#
    );
    write(&root.join("package.json"), &root_pkg);
    write(
        &root.join("packages/a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );

    let ecosystem = Arc::new(NpmEcosystem::new(Arc::new(HttpCache::new())));
    let hover = hover_markdown(
        &ecosystem,
        &root.join("package.json"),
        &root_pkg,
        "left-pad",
    )
    .await;
    assert!(
        hover.contains("**Used by** at least 1 workspace package"),
        "expected bounded truncated glob walk to succeed and count packages/a:\n{hover}"
    );
}
