//! #2226: no writer may change the version of `exclude` or the left side of `replace`.

#![expect(clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::ecosystem::{ParsedManifest, parse_manifest_now};
use deps_core::edit::{UpdateCandidate, VulnFixSkip};
use deps_core::{
    ConcreteVersion, Ecosystem, FreshnessSettings, NormalizedName, PackageVersions, VersionData,
};
use deps_go::GoEcosystem;

const MODULE: &str = "github.com/google/uuid";

/// Only line 4 is a `require`; every other versioned line is a directive operand.
const GO_MOD: &str = "module m\n\ngo 1.22\n\nrequire github.com/google/uuid v1.0.0\n\nexclude github.com/google/uuid v0.9.9\n\nreplace github.com/google/uuid v0.9.8 => github.com/fork/uuid v1.0.0\n\nexclude (\n\tgithub.com/google/uuid v0.9.7\n)\n\nreplace (\n\tgithub.com/google/uuid v0.9.6 => ../uuid\n)\n";
const REQUIRE_LINE: u32 = 4;

fn manifests() -> [String; 2] {
    [GO_MOD.to_owned(), GO_MOD.replace('\n', "\r\n")]
}

fn uri() -> url::Url {
    url::Url::parse("file:///project/go.mod").expect("uri")
}

fn parse(content: &str) -> Box<dyn ParsedManifest> {
    let ecosystem: Arc<dyn Ecosystem> =
        Arc::new(GoEcosystem::new(Arc::new(deps_core::HttpCache::new())));
    parse_manifest_now(&ecosystem, content, &uri()).expect("parse")
}

fn cached() -> HashMap<NormalizedName, PackageVersions> {
    let available: Arc<[ConcreteVersion]> = ["v1.6.0", "v1.0.0"].map(ConcreteVersion::new).into();
    HashMap::from([(
        NormalizedName::for_test(MODULE),
        PackageVersions::new(ConcreteVersion::new("v1.6.0"), available),
    )])
}

#[tokio::test]
async fn bulk_planner_only_updates_the_require_line() {
    let cached = cached();
    let resolved = HashMap::new();
    for content in manifests() {
        let candidates = parse(&content).collect_update_candidates(
            &content,
            VersionData::new(&cached, &resolved),
            FreshnessSettings::Disabled,
        );

        let [UpdateCandidate::Planned(planned)] = candidates.as_slice() else {
            panic!("{content:?}: {candidates:?}");
        };
        assert_eq!(planned.edit.range.start.line, REQUIRE_LINE);
        assert_eq!(planned.edit.new_text, "v1.6.0");
    }
}

#[tokio::test]
async fn security_fix_refuses_directive_operands() {
    for content in manifests() {
        let manifest = parse(&content);
        let mut outcomes = Vec::new();
        manifest.for_each_formatted_dependency(&mut |bound| {
            let dep = bound.dependency();
            let range = dep.version_range().expect("every entry has a version");
            let current = dep.version_requirement().expect("requirement");
            outcomes.push((
                range.start.line,
                bound
                    .plan_verified_fix(range, current.as_str(), "v1.6.0")
                    .map(|planned| planned.edit.new_text),
            ));
        });

        assert_eq!(outcomes.len(), 5, "{content:?}");
        for (line, outcome) in outcomes {
            if line == REQUIRE_LINE {
                assert_eq!(outcome.as_deref(), Ok("v1.6.0"));
            } else {
                assert_eq!(outcome, Err(VulnFixSkip::VersionSelector), "line {line}");
            }
        }
    }
}

#[cfg(feature = "lsp-responses")]
#[tokio::test]
async fn lens_and_code_actions_leave_directive_operands_alone() {
    let cached = cached();
    let resolved = HashMap::new();
    let uri = uri();
    for content in manifests() {
        let manifest = parse(&content);
        let versions = VersionData::new(&cached, &resolved);

        let edits = manifest.collect_update_all_edits(
            &content,
            versions,
            FreshnessSettings::Disabled,
            deps_core::edit::UpdateScope::All,
        );
        let [edit] = edits.as_slice() else {
            panic!("{content:?}: {edits:?}");
        };
        assert_eq!(edit.range.start.line, REQUIRE_LINE);

        // The unpublished versions would otherwise be offered an "unsatisfiable" fix.
        let mut selectors = Vec::new();
        manifest.for_each_formatted_dependency(&mut |bound| {
            let range = bound.dependency().version_range().expect("version");
            if range.start.line != REQUIRE_LINE {
                selectors.push(range.start.into());
            }
        });
        assert_eq!(selectors.len(), 4);
        for position in selectors {
            let actions = manifest
                .generate_code_actions(
                    position,
                    &uri,
                    versions,
                    FreshnessSettings::Disabled,
                    &content,
                )
                .await;
            assert!(actions.is_empty(), "{position:?}: {actions:?}");
        }
    }
}
