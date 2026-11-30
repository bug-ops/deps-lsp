//! #2242 acceptance: findings follow the version the build uses. A `require` that a module
//! `replace` or an `exclude` overrides is not judged, and the replacement target is.

#![cfg(all(feature = "go", feature = "lsp-responses"))]
#![expect(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::lsp_helpers::{
    DiagnosticSeverities, PackageVersions, generate_diagnostics_from_cache, generate_hover,
    generate_inlay_hints,
};
use deps_core::net_policy::{MapEnv, RegistryAccessPolicy};
use deps_core::test_util::{MockRegistry, MockVersion, stub_document_with};
use deps_core::{
    ConcreteVersion, Dependency, DependencySource, EcosystemConfig, EcosystemId, FreshnessSettings,
    LoadingState, NormalizedName, PublishTime, TypedParseResult, VersionData,
};
use deps_engine::classify::osv::build_scan_targets;
use deps_go::config::{GOPRIVATE_CHAIN_KEY, GoEnvCache, GoParseContext, GoProcessEnv};
use deps_go::{GoFormatter, GoParseResult, parse_go_mod_with_context};
use url::Url;

const GIN: &str = "github.com/gin-gonic/gin";
const REQUIRE_LINE: u32 = 4;
const DIRECTIVE_LINE: u32 = 6;

/// Issue case A: an unversioned replace downgrades the required version.
const CASE_A: &str = "module m\n\ngo 1.22\n\n\
require github.com/gin-gonic/gin v1.10.1\n\n\
replace github.com/gin-gonic/gin => github.com/gin-gonic/gin v1.6.0\n";

/// Issue case B: a versioned replace of the required version upgrades it.
const CASE_B: &str = "module m\n\ngo 1.22\n\n\
require github.com/gin-gonic/gin v1.6.0\n\n\
replace github.com/gin-gonic/gin v1.6.0 => github.com/gin-gonic/gin v1.10.1\n";

const EXCLUDED: &str = "module m\n\ngo 1.22\n\n\
require github.com/gin-gonic/gin v1.10.1\n\n\
exclude github.com/gin-gonic/gin v1.10.1\n";

/// LF, CRLF and mixed line endings of `content`.
fn endings(content: &str) -> [String; 3] {
    [
        content.to_owned(),
        content.replace('\n', "\r\n"),
        content.replacen('\n', "\r\n", 5),
    ]
}

fn parse_with_env(content: &str, env: &MapEnv) -> (tempfile::TempDir, Url, GoParseResult) {
    let ctx = GoParseContext::new(
        Arc::new(RegistryAccessPolicy::default()),
        Arc::new(GoEnvCache::new()),
        None,
        Arc::new(GoProcessEnv::from_env(env)),
    );
    let dir = tempfile::tempdir().unwrap();
    let uri = Url::from_file_path(dir.path().join("go.mod")).unwrap();
    let result = parse_go_mod_with_context(content, &uri, &ctx).unwrap();
    (dir, uri, result)
}

fn parse(content: &str) -> (tempfile::TempDir, Url, GoParseResult) {
    parse_with_env(
        content,
        &MapEnv::new().with_var("GOPROXY", "https://proxy.golang.org"),
    )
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

/// `go.sum` after `go mod tidy` records the version the build uses.
fn go_sum(version: &str) -> HashMap<NormalizedName, ConcreteVersion> {
    HashMap::from([(NormalizedName::for_test(GIN), ConcreteVersion::new(version))])
}

fn queried(content: &str, resolved: &HashMap<NormalizedName, ConcreteVersion>) -> Vec<String> {
    let (_dir, _uri, result) = parse(content);
    let document = stub_document_with(result, GoFormatter, EcosystemId::Go);
    let (targets, _) = build_scan_targets(document.as_ref(), resolved, &HashMap::new());
    targets
        .iter()
        .map(|t| t.display_version.to_string())
        .collect()
}

fn diagnostic_lines(
    content: &str,
    resolved: &HashMap<NormalizedName, ConcreteVersion>,
) -> Vec<u32> {
    let (_dir, uri, result) = parse(content);
    let cached = cached();
    generate_diagnostics_from_cache(
        &result,
        VersionData::new(&cached, resolved),
        &GoFormatter,
        &uri,
        FreshnessSettings::Disabled,
        DiagnosticSeverities::default(),
        PublishTime::now(),
    )
    .iter()
    .map(|d| d.range.start.line)
    .collect()
}

fn hint_lines(content: &str, resolved: &HashMap<NormalizedName, ConcreteVersion>) -> Vec<u32> {
    let (_dir, _uri, result) = parse(content);
    let cached = cached();
    generate_inlay_hints(
        &result,
        VersionData::new(&cached, resolved),
        FreshnessSettings::Disabled,
        LoadingState::Loaded,
        &EcosystemConfig::new(),
        &GoFormatter,
    )
    .iter()
    .map(|h| h.position.line)
    .collect()
}

/// The hover over the version of the declaration on `line`.
async fn hover_on_line(content: &str, line: u32) -> String {
    let (_dir, _uri, result) = parse(content);
    let cached = cached();
    let resolved = HashMap::new();
    let registry = MockRegistry::new().with_versions(vec![
        MockVersion::new("v1.11.0"),
        MockVersion::new("v1.10.1"),
        MockVersion::new("v1.6.0"),
    ]);
    let position = result
        .own_dependencies()
        .iter()
        .filter_map(|dep| dep.version_range())
        .find(|range| range.start.line == line)
        .expect("a versioned declaration on the line")
        .start;
    let hover = generate_hover(
        &result,
        position.into(),
        VersionData::new(&cached, &resolved),
        &registry,
        &GoFormatter,
        FreshnessSettings::Disabled,
        PublishTime::now(),
    )
    .await
    .expect("hover");
    format!("{hover:?}")
}

#[test]
fn case_a_judges_the_replacement_target_and_not_the_require() {
    for content in endings(CASE_A) {
        for resolved in [HashMap::new(), go_sum("v1.6.0")] {
            assert_eq!(queried(&content, &resolved), ["v1.6.0"], "{content:?}");
            assert_eq!(
                diagnostic_lines(&content, &resolved),
                [DIRECTIVE_LINE],
                "{content:?}"
            );
            assert_eq!(
                hint_lines(&content, &resolved),
                [DIRECTIVE_LINE],
                "{content:?}"
            );
        }
    }
}

#[test]
fn case_b_judges_the_upgraded_target_and_not_the_replaced_version() {
    for content in endings(CASE_B) {
        for resolved in [HashMap::new(), go_sum("v1.10.1")] {
            assert_eq!(queried(&content, &resolved), ["v1.10.1"], "{content:?}");
            assert_eq!(
                diagnostic_lines(&content, &resolved),
                [DIRECTIVE_LINE],
                "{content:?}"
            );
            assert_eq!(
                hint_lines(&content, &resolved),
                [DIRECTIVE_LINE],
                "{content:?}"
            );
        }
    }
}

#[test]
fn block_form_directives_behave_like_single_line_ones() {
    let content = "module m\n\ngo 1.22\n\n\
require (\n\tgithub.com/gin-gonic/gin v1.10.1\n)\n\n\
replace (\n\tgithub.com/gin-gonic/gin => github.com/gin-gonic/gin v1.6.0\n)\n";
    for content in endings(content) {
        let resolved = HashMap::new();
        assert_eq!(queried(&content, &resolved), ["v1.6.0"], "{content:?}");
        assert_eq!(diagnostic_lines(&content, &resolved), [9], "{content:?}");
    }
}

#[test]
fn target_ranges_point_at_the_right_hand_tokens_when_target_equals_module() {
    let (_dir, _uri, result) = parse(CASE_A);
    let line = CASE_A.lines().nth(DIRECTIVE_LINE as usize).unwrap();
    let target = result
        .dependencies
        .iter()
        .find(|d| d.module_path_range.start.line == DIRECTIVE_LINE && d.version_range.is_some())
        .expect("an entry for the replacement target");

    let name = target.module_path_range.start.character as usize;
    assert_eq!(name, line.rfind(GIN).unwrap());
    let version = target.version_range.expect("target version range");
    assert_eq!(
        line.get(version.start.character as usize..version.end.character as usize)
            .unwrap(),
        "v1.6.0"
    );
}

#[test]
fn excluded_require_is_not_judged() {
    for content in endings(EXCLUDED) {
        let resolved = HashMap::new();
        assert!(queried(&content, &resolved).is_empty(), "{content:?}");
        assert!(
            diagnostic_lines(&content, &resolved).is_empty(),
            "{content:?}"
        );
        assert!(hint_lines(&content, &resolved).is_empty(), "{content:?}");
    }
}

#[tokio::test]
async fn replaced_require_hover_names_the_replacement() {
    let hover = hover_on_line(CASE_A, REQUIRE_LINE).await;

    assert!(
        hover.contains("Replaced by `github.com/gin-gonic/gin` `v1.6.0`"),
        "{hover}"
    );
    assert!(!hover.contains("**Current**"), "{hover}");
}

#[tokio::test]
async fn excluded_require_hover_says_the_build_does_not_use_it() {
    let hover = hover_on_line(EXCLUDED, REQUIRE_LINE).await;

    assert!(
        hover.contains("Excluded: the build does not use this version"),
        "{hover}"
    );
    assert!(!hover.contains("**Current**"), "{hover}");
}

#[test]
fn goprivate_replacement_target_routes_by_its_own_source() {
    let content = "module m\n\ngo 1.22\n\n\
require github.com/gin-gonic/gin v1.10.1\n\n\
replace github.com/gin-gonic/gin => private.example/fork/gin v1.0.0\n";
    let env = MapEnv::new()
        .with_var("GOPROXY", "https://proxy.golang.org")
        .with_var("GOPRIVATE", "private.example/*");
    let (_dir, _uri, result) = parse_with_env(content, &env);

    let target = result
        .dependencies
        .iter()
        .find(|d| d.name().as_str() == "private.example/fork/gin")
        .expect("an entry for the replacement target");
    assert_eq!(
        target.source,
        DependencySource::AlternateRegistry {
            index: GOPRIVATE_CHAIN_KEY.to_string(),
            mirrors_public_registry: false,
        }
    );

    let document = stub_document_with(result, GoFormatter, EcosystemId::Go);
    let (targets, _) = build_scan_targets(document.as_ref(), &HashMap::new(), &HashMap::new());
    assert!(
        targets.is_empty(),
        "neither the private target nor the overridden require is queried"
    );
}
