//! #2242 acceptance: bulk writers leave a replacement target and an overridden `require` alone;
//! a per-position action moves only the right-hand version of the target.

#![expect(clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::ecosystem::{ParsedManifest, parse_manifest_now};
#[cfg(feature = "lsp-responses")]
use deps_core::net_policy::MapEnv;
use deps_core::{
    ConcreteVersion, Ecosystem, FreshnessSettings, NormalizedName, PackageVersions, VersionData,
};
#[cfg(feature = "lsp-responses")]
use deps_go::config::GoProcessEnv;
use deps_go::{GoEcosystem, GoParseContext, GoRegistry};

const GIN: &str = "github.com/gin-gonic/gin";
#[cfg(feature = "lsp-responses")]
const REQUIRE_LINE: u32 = 4;
#[cfg(feature = "lsp-responses")]
const REPLACE_LINE: u32 = 6;

/// The target is the replaced module itself, so a text search would find the left side first.
const GO_MOD: &str = "module m\n\ngo 1.22\n\n\
require github.com/gin-gonic/gin v1.10.1\n\n\
replace github.com/gin-gonic/gin => github.com/gin-gonic/gin v1.6.0\n";

fn manifests() -> [String; 2] {
    [GO_MOD.to_owned(), GO_MOD.replace('\n', "\r\n")]
}

fn uri() -> url::Url {
    url::Url::parse("file:///project/go.mod").expect("uri")
}

fn parse(content: &str, context: GoParseContext) -> Box<dyn ParsedManifest> {
    let registry = Arc::new(GoRegistry::new(Arc::new(deps_core::HttpCache::new())));
    let ecosystem: Arc<dyn Ecosystem> = Arc::new(GoEcosystem::with_context(registry, context));
    parse_manifest_now(&ecosystem, content, &uri()).expect("parse")
}

fn cached() -> HashMap<NormalizedName, PackageVersions> {
    let available: Arc<[ConcreteVersion]> = ["v1.11.0", "v1.10.1", "v1.6.0"]
        .map(ConcreteVersion::new)
        .into();
    HashMap::from([(
        NormalizedName::for_test(GIN),
        PackageVersions::new(ConcreteVersion::new("v1.11.0"), available),
    )])
}

#[tokio::test]
async fn bulk_planner_plans_nothing_for_target_or_overridden_require() {
    let cached = cached();
    let resolved = HashMap::new();
    for content in manifests() {
        let candidates = parse(&content, GoParseContext::default()).collect_update_candidates(
            &content,
            VersionData::new(&cached, &resolved),
            FreshnessSettings::Disabled,
        );

        assert!(candidates.is_empty(), "{content:?}: {candidates:?}");
    }
}

#[cfg(feature = "lsp-responses")]
#[tokio::test]
async fn lens_skips_the_target_and_code_actions_rewrite_only_its_right_hand_version() {
    let cached = cached();
    let resolved = HashMap::new();
    let uri = uri();
    let mut proxy = mockito::Server::new_async().await;
    let version_list = proxy
        .mock("GET", format!("/{GIN}/@v/list").as_str())
        .with_body("v1.6.0\nv1.10.1\nv1.11.0\n")
        .expect_at_least(1)
        .create_async()
        .await;
    let env = MapEnv::new().with_var("GOPROXY", &proxy.url());
    let mut context = GoParseContext::default();
    context.process_env = Arc::new(GoProcessEnv::from_env(&env));
    for content in manifests() {
        let manifest = parse(&content, context.clone());
        let versions = VersionData::new(&cached, &resolved);
        let edits = manifest.collect_update_all_edits(
            &content,
            versions,
            FreshnessSettings::Disabled,
            deps_core::edit::UpdateScope::All,
        );
        assert!(edits.is_empty(), "{content:?}: {edits:?}");

        let line = GO_MOD.lines().nth(REPLACE_LINE as usize).expect("line");
        let column = u32::try_from(line.rfind("v1.6.0").expect("version")).expect("column");
        let mut positions = Vec::new();
        manifest.for_each_formatted_dependency(&mut |bound| {
            let Some(range) = bound.dependency().version_range() else {
                return;
            };
            positions.push(range.start);
        });
        let lines: Vec<u32> = positions.iter().map(|p| p.line).collect();
        assert_eq!(lines, [REQUIRE_LINE, REPLACE_LINE], "{content:?}");

        for position in positions {
            let actions = manifest
                .generate_code_actions(
                    position.into(),
                    &uri,
                    versions,
                    FreshnessSettings::Disabled,
                    &content,
                )
                .await;
            if position.line == REQUIRE_LINE {
                assert!(actions.is_empty(), "{content:?}: {actions:?}");
                continue;
            }
            let edits: Vec<_> = actions
                .iter()
                .filter_map(|action| action.edit.as_ref()?.changes.as_ref())
                .flat_map(|changes| changes.values().flatten())
                .collect();
            assert!(!edits.is_empty(), "{content:?}: {actions:?}");
            for edit in edits {
                assert_eq!(edit.range.start.line, REPLACE_LINE, "{content:?}");
                assert_eq!(edit.range.start.character, column, "{content:?}");
                assert_eq!(edit.range.end.character, column + 6, "{content:?}");
            }
        }
    }
    version_list.assert_async().await;
}
