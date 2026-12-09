//! #2528 acceptance: a `go.work` replacement is a version in use but never rewritten at its
//! declaration, by a bulk writer or a per-position action alike.

#![expect(clippy::expect_used, reason = "test code")]

use std::sync::Arc;

use deps_core::ecosystem::{ParsedManifest, parse_manifest_now};
use deps_core::edit::{VulnFixSkip, plan_verified_fix};
use deps_core::{Dependency, Ecosystem, RewriteRestriction};
use deps_go::{GoDirective, GoEcosystem, GoFormatter, parse_go_mod};
use url::Url;

const GO_WORK: &str = "go 1.22\n\nuse .\n\n\
replace github.com/gin-gonic/gin v1.10.0 => github.com/gin-gonic/gin v1.9.0\n";
const GO_MOD: &str = "module m\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n";

fn workspace() -> (tempfile::TempDir, Url) {
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(dir.path().join("go.work"), GO_WORK).expect("go.work");
    let uri = Url::from_file_path(dir.path().join("go.mod")).expect("uri");
    (dir, uri)
}

fn parse(uri: &Url) -> Box<dyn ParsedManifest> {
    let ecosystem: Arc<dyn Ecosystem> =
        Arc::new(GoEcosystem::new(Arc::new(deps_core::HttpCache::new())));
    parse_manifest_now(&ecosystem, GO_MOD, uri).expect("parse")
}

#[tokio::test]
async fn picked_and_bulk_rewrites_of_the_target_are_refused() {
    let (_dir, uri) = workspace();
    let result = parse_go_mod(GO_MOD, &uri);
    let target = result
        .dependencies
        .iter()
        .find(|dep| dep.directive == GoDirective::WorkspaceTarget)
        .expect("workspace target");
    let restriction = target.rewrite_restriction().expect("restriction");
    assert_eq!(restriction, RewriteRestriction::WorkspaceReplacement);
    assert!(restriction.forbids_picked_rewrite());

    let range = target.module_path_range;
    let picked = plan_verified_fix(target, range, "v1.9.0", "v1.9.1", &GoFormatter)
        .map(|planned| planned.edit.new_text);
    assert_eq!(picked, Err(VulnFixSkip::WorkspaceReplacement));

    let manifest = parse(&uri);
    let mut bulk = Vec::new();
    manifest.for_each_formatted_dependency(&mut |bound| {
        if bound.dependency().rewrite_restriction() == Some(restriction) {
            bulk.push(bound.plan_verified_fix(range, "v1.9.0", "v1.9.1").is_err());
        }
    });
    assert_eq!(bulk, [true]);
}

#[cfg(feature = "lsp-responses")]
#[tokio::test]
async fn code_actions_offer_no_rewrite_for_the_target() {
    use std::collections::HashMap;

    use deps_core::{
        ConcreteVersion, FreshnessSettings, NormalizedName, PackageVersions, VersionData,
    };

    let (_dir, uri) = workspace();
    let manifest = parse(&uri);
    let available: Arc<[ConcreteVersion]> = ["v1.10.0", "v1.9.1", "v1.9.0"]
        .map(ConcreteVersion::new)
        .into();
    let cached = HashMap::from([(
        NormalizedName::for_test("github.com/gin-gonic/gin"),
        PackageVersions::new(ConcreteVersion::new("v1.10.0"), available),
    )]);
    let resolved = HashMap::new();
    let versions = VersionData::new(&cached, &resolved);

    let result = parse_go_mod(GO_MOD, &uri);
    let target = result
        .dependencies
        .iter()
        .find(|dep| dep.directive == GoDirective::WorkspaceTarget)
        .expect("workspace target");
    let range = target.module_path_range;
    for position in [range.start, range.end] {
        let actions = manifest
            .generate_code_actions(
                position.into(),
                &uri,
                versions,
                FreshnessSettings::Disabled,
                GO_MOD,
            )
            .await;
        let edits = actions
            .iter()
            .filter_map(|action| action.edit.as_ref()?.changes.as_ref())
            .flat_map(|changes| changes.values().flatten())
            .count();
        assert_eq!(edits, 0, "{actions:?}");
    }
}
