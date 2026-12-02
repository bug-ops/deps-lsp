//! Acceptance tests (tester-owned) for #2329: Yarn/npm `patch:` and `exec:` protocol
//! specifiers (including bare `"patch:"` / `"exec:"`) classify as `DependencySource::Workspace`
//! across `package.json`, Bun catalogs, `pnpm-workspace.yaml`, and `.yarnrc.yml`, emit no
//! outdated diagnostics, and are never rewritten by bulk update.

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::diagnostic::DiagnosticKind;
use deps_core::ecosystem::Ecosystem;
use deps_core::lsp_helpers::{DiagnosticSeverities, PackageVersions, VersionData};
use deps_core::parser::DependencySource;
use deps_core::{FreshnessSettings, HttpCache, NormalizedName};
use deps_npm::config::NpmParseContext;
use deps_npm::parser::parse_package_json_with_context;
use deps_npm::workspace::{parse_pnpm_workspace_manifest, parse_yarn_rc_manifest};
use deps_npm::{NpmEcosystem, NpmParseResult};
use url::Url;

fn assert_all_workspace(result: &NpmParseResult, label: &str) {
    assert!(
        !result.dependencies.is_empty(),
        "{label}: expected parsed dependencies"
    );
    for dep in &result.dependencies {
        assert_eq!(
            dep.source,
            DependencySource::Workspace,
            "{label}: `{}` ({:?}) must classify as Workspace",
            dep.name.as_str(),
            dep.version_req
        );
    }
}

#[test]
fn patch_and_exec_specifiers_classify_as_workspace_across_all_npm_manifests() {
    let _guard = deps_core::fs_probe::snapshot_guard();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    let ctx = NpmParseContext::default();

    let pkg_json = r#"{
  "dependencies": {
    "lodash": "patch:lodash@npm%3A4.17.21#./my.patch",
    "gen": "exec:./gen.js",
    "bare-patch": "patch:",
    "bare-exec": "exec:"
  },
  "workspaces": {
    "catalog": {
      "ws-patch": "patch:ws@npm%3A1.0.0#./ws.patch",
      "ws-exec": "exec:./ws.js"
    }
  },
  "catalogs": {
    "tools": {
      "top-patch": "patch:",
      "top-exec": "exec:"
    }
  }
}"#;
    let pkg_uri = Url::from_file_path(root.join("package.json")).expect("uri");
    let pkg_res = parse_package_json_with_context(pkg_json, &pkg_uri, &ctx).expect("parse json");
    assert_all_workspace(&pkg_res, "package.json + bun catalogs");

    let pnpm_yaml = "\
catalog:
  lodash: \"patch:lodash@npm%3A4.17.21#./my.patch\"
  gen: \"exec:./gen.js\"
catalogs:
  tools:
    bare-patch: \"patch:\"
    bare-exec: \"exec:\"
";
    let pnpm_uri = Url::from_file_path(root.join("pnpm-workspace.yaml")).expect("uri");
    let pnpm_res = parse_pnpm_workspace_manifest(pnpm_yaml, &pnpm_uri, &ctx).expect("parse pnpm");
    assert_all_workspace(&pnpm_res, "pnpm-workspace.yaml");

    let yarn_rc = "\
catalog:
  lodash: \"patch:lodash@npm%3A4.17.21#./my.patch\"
  gen: \"exec:./gen.js\"
catalogs:
  tools:
    bare-patch: \"patch:\"
    bare-exec: \"exec:\"
";
    let yarn_uri = Url::from_file_path(root.join(".yarnrc.yml")).expect("uri");
    let yarn_res = parse_yarn_rc_manifest(yarn_rc, &yarn_uri, &ctx).expect("parse yarnrc");
    assert_all_workspace(&yarn_res, ".yarnrc.yml");
}

#[tokio::test]
async fn patch_and_exec_emit_no_outdated_diagnostic_and_no_bulk_update_edit() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    let pkg_path = root.join("package.json");
    let content = r#"{
  "dependencies": {
    "lodash": "patch:lodash@npm%3A4.17.21#./my.patch",
    "gen": "exec:./gen.js",
    "bare-patch": "patch:",
    "bare-exec": "exec:"
  }
}"#;
    std::fs::write(&pkg_path, content).expect("write");
    let uri = Url::from_file_path(&pkg_path).expect("uri");

    let ecosystem = Arc::new(NpmEcosystem::new(Arc::new(HttpCache::new())));
    let manifest = ecosystem
        .parse_manifest(content, &uri)
        .await
        .expect("parse manifest");

    let cached = HashMap::from([
        (
            NormalizedName::for_test("lodash"),
            PackageVersions::latest_only("9.9.9"),
        ),
        (
            NormalizedName::for_test("gen"),
            PackageVersions::latest_only("9.9.9"),
        ),
        (
            NormalizedName::for_test("bare-patch"),
            PackageVersions::latest_only("9.9.9"),
        ),
        (
            NormalizedName::for_test("bare-exec"),
            PackageVersions::latest_only("9.9.9"),
        ),
    ]);
    let resolved = HashMap::new();
    let versions = VersionData::new(&cached, &resolved);
    let freshness = FreshnessSettings::default();

    let diagnostics = manifest
        .generate_diagnostics(versions, &uri, freshness, DiagnosticSeverities::default())
        .await;
    let outdated: Vec<_> = diagnostics
        .iter()
        .filter(|d| matches!(d.kind(), DiagnosticKind::Outdated))
        .collect();
    assert!(
        outdated.is_empty(),
        "patch:/exec: must never trigger outdated diagnostics: {outdated:?}"
    );

    #[cfg(feature = "lsp-responses")]
    {
        let edits = manifest.collect_update_all_edits(
            content,
            versions,
            freshness,
            deps_core::edit::UpdateScope::All,
        );
        assert!(
            edits.is_empty(),
            "patch:/exec: must never produce update edits: {edits:?}"
        );
    }
}
