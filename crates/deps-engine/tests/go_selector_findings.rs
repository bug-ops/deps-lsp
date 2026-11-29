//! #2234 acceptance: the version on `go.mod` `exclude` lines and on the left side of `replace`
//! selects a release for the directive to act on. It is not a version in use, so it gets no
//! vulnerability query, outdated diagnostic or inlay hint, while the `require` line of the same
//! module keeps all of them.

#![cfg(all(feature = "go", feature = "lsp-responses"))]
#![expect(clippy::unwrap_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::lsp_helpers::{
    DiagnosticSeverities, PackageVersions, generate_diagnostics_from_cache, generate_inlay_hints,
};
use deps_core::net_policy::{MapEnv, RegistryAccessPolicy};
use deps_core::osv::{LockPresence, ScanOutcome, SkipReason};
use deps_core::test_util::stub_document_with;
use deps_core::{
    ConcreteVersion, EcosystemConfig, EcosystemId, FreshnessSettings, LoadingState, NormalizedName,
    PublishTime, VersionData,
};
use deps_engine::classify::osv::build_scan_targets;
use deps_go::config::{GoEnvCache, GoParseContext, GoProcessEnv};
use deps_go::{GoFormatter, GoParseResult, parse_go_mod_with_context};
use url::Url;

const GIN: &str = "github.com/gin-gonic/gin";
const REQUIRE_LINE: u32 = 4;

/// The issue's reproduction; lines 6 (`exclude`) and 8 (`replace`) are the selectors.
const GO_MOD: &str = "module m\n\ngo 1.22\n\n\
require github.com/gin-gonic/gin v1.10.1\n\n\
exclude github.com/gin-gonic/gin v1.6.0\n\n\
replace github.com/gin-gonic/gin v1.6.1 => github.com/example/gin v1.6.2\n";

/// The same declarations with the selectors ahead of the `require` line.
const GO_MOD_SELECTORS_FIRST: &str = "module m\n\ngo 1.22\n\n\
exclude github.com/gin-gonic/gin v1.6.0\n\n\
replace github.com/gin-gonic/gin v1.6.1 => github.com/example/gin v1.6.2\n\n\
require github.com/gin-gonic/gin v1.10.1\n";

fn contents() -> [String; 4] {
    [
        GO_MOD.to_owned(),
        GO_MOD.replace('\n', "\r\n"),
        GO_MOD_SELECTORS_FIRST.to_owned(),
        GO_MOD_SELECTORS_FIRST.replace('\n', "\r\n"),
    ]
}

fn parse(content: &str) -> (tempfile::TempDir, Url, GoParseResult) {
    let env = MapEnv::new().with_var("GOPROXY", "https://proxy.golang.org");
    let ctx = GoParseContext::new(
        Arc::new(RegistryAccessPolicy::default()),
        Arc::new(GoEnvCache::new()),
        None,
        Arc::new(GoProcessEnv::from_env(&env)),
    );
    let dir = tempfile::tempdir().unwrap();
    let uri = Url::from_file_path(dir.path().join("go.mod")).unwrap();
    let result = parse_go_mod_with_context(content, &uri, &ctx).unwrap();
    (dir, uri, result)
}

/// `go.sum` pins gin to the required version, as in a real project.
fn resolved() -> HashMap<NormalizedName, ConcreteVersion> {
    HashMap::from([(
        NormalizedName::for_test(GIN),
        ConcreteVersion::new("v1.10.1"),
    )])
}

fn cached() -> HashMap<NormalizedName, PackageVersions> {
    let available: Arc<[ConcreteVersion]> = ["v1.11.0", "v1.10.1", "v1.6.1", "v1.6.0"]
        .map(ConcreteVersion::new)
        .into();
    HashMap::from([(
        NormalizedName::for_test(GIN),
        PackageVersions::new(ConcreteVersion::new("v1.11.0"), available),
    )])
}

fn require_line_of(content: &str) -> u32 {
    let index = content
        .lines()
        .position(|line| line.starts_with("require"))
        .unwrap();
    u32::try_from(index).unwrap()
}

#[test]
fn version_selector_is_a_silent_structural_skip() {
    let reason = SkipReason::VersionSelector;
    assert!(reason.is_structural());
    assert_eq!(reason.unchecked_reason(), None);
    for lock in [LockPresence::Found, LockPresence::Absent] {
        assert_eq!(reason.coverage_gap(lock), None);
    }
}

#[test]
fn build_scan_targets_queries_only_the_required_version() {
    for content in contents() {
        for resolved in [HashMap::new(), resolved()] {
            let (_dir, _uri, result) = parse(&content);
            let document = stub_document_with(result, GoFormatter, EcosystemId::Go);

            let (targets, skipped) =
                build_scan_targets(document.as_ref(), &resolved, &HashMap::new());

            let queried: Vec<&str> = targets.iter().map(|t| t.display_version.as_str()).collect();
            assert_eq!(queried, ["v1.10.1"], "{content:?}");
            assert!(
                skipped
                    .values()
                    .any(|o| matches!(o, ScanOutcome::Skipped(SkipReason::VersionSelector))),
                "{content:?}: selector entries stay in the outcome map: {skipped:?}"
            );
            assert!(
                !skipped.contains_key(&targets[0].key),
                "{content:?}: a selector never takes the require line's key: {skipped:?}"
            );
        }
    }
}

#[test]
fn diagnostics_leave_selector_lines_alone_and_keep_the_require_line() {
    let cached = cached();
    for content in contents() {
        let (_dir, uri, result) = parse(&content);
        let resolved = resolved();

        let diagnostics = generate_diagnostics_from_cache(
            &result,
            VersionData::new(&cached, &resolved),
            &GoFormatter,
            &uri,
            FreshnessSettings::Disabled,
            DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        let lines: Vec<u32> = diagnostics.iter().map(|d| d.range.start.line).collect();
        assert_eq!(
            lines,
            [require_line_of(&content)],
            "{content:?}: {diagnostics:?}"
        );
    }
}

#[test]
fn inlay_hints_are_emitted_for_the_require_line_only() {
    let cached = cached();
    let (_dir, _uri, result) = parse(GO_MOD);
    let resolved = resolved();

    let hints = generate_inlay_hints(
        &result,
        VersionData::new(&cached, &resolved),
        FreshnessSettings::Disabled,
        LoadingState::Loaded,
        &EcosystemConfig::new(),
        &GoFormatter,
    );

    let lines: Vec<u32> = hints.iter().map(|h| h.position.line).collect();
    assert_eq!(lines, [REQUIRE_LINE], "{hints:?}");
}
