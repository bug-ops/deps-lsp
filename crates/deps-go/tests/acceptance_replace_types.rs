//! #2242 acceptance: the typed form of overridden requires and replacement targets (plan
//! Contracts, "`parse_go_mod_with_context`").

#![expect(clippy::expect_used, reason = "test code")]

use std::sync::Arc;

use deps_core::ecosystem::{ParsedManifest, parse_manifest_now};
use deps_core::edit::VulnFixSkip;
use deps_core::lsp_helpers::{DependencyFormatter as _, HoverProvenance};
use deps_core::{Dependency, Ecosystem, RewriteRestriction, VersionOverride};
use deps_go::{GoDependency, GoDirective, GoEcosystem, GoFormatter, parse_go_mod};
use url::Url;

fn uri() -> Url {
    Url::parse("file:///project/go.mod").expect("uri")
}

fn replaced(module: &str, version: &str) -> GoDirective {
    GoDirective::OverriddenRequire(VersionOverride::Replaced {
        module: module.into(),
        version: version.into(),
    })
}

fn excluded() -> GoDirective {
    GoDirective::OverriddenRequire(VersionOverride::Excluded)
}

fn entries(content: &str) -> Vec<GoDependency> {
    parse_go_mod(content, &uri()).expect("parse").dependencies
}

fn require_directive(directives: &str) -> GoDirective {
    entries(&format!(
        "module m\n\nrequire example.com/a v1.0.0\n\n{directives}\n"
    ))
    .into_iter()
    .find(|d| d.module_path_range.start.line == 2)
    .expect("the require entry")
    .directive
}

/// The name and version of every replacement target, in order.
fn targets(content: &str) -> Vec<(String, String)> {
    entries(content)
        .into_iter()
        .filter(|d| d.directive == GoDirective::ReplaceTarget)
        .map(|d| {
            (
                d.module_path.as_str().to_owned(),
                d.version.expect("target version").as_str().to_owned(),
            )
        })
        .collect()
}

#[test]
fn require_directive_follows_the_replace_and_exclude_in_effect() {
    let cases = [
        (
            "replace example.com/a => example.com/t v2.0.0",
            replaced("example.com/t", "v2.0.0"),
        ),
        (
            "replace example.com/a v1.0.0 => example.com/t v2.0.0",
            replaced("example.com/t", "v2.0.0"),
        ),
        (
            "replace example.com/a => example.com/u v3.0.0\n\
             replace example.com/a v1.0.0 => example.com/t v2.0.0",
            replaced("example.com/t", "v2.0.0"),
        ),
        (
            "replace example.com/a => example.com/t v2.0.0\n\
             replace example.com/a => example.com/u v3.0.0",
            replaced("example.com/u", "v3.0.0"),
        ),
        ("exclude example.com/a v1.0.0", excluded()),
        // An excluded version is never selected, so only an unversioned replace applies.
        (
            "exclude example.com/a v1.0.0\nreplace example.com/a => example.com/t v2.0.0",
            replaced("example.com/t", "v2.0.0"),
        ),
        (
            "exclude example.com/a v1.0.0\n\
             replace example.com/a v1.0.0 => example.com/t v2.0.0",
            excluded(),
        ),
        (
            "replace example.com/a v0.9.0 => example.com/t v2.0.0",
            GoDirective::Require,
        ),
        ("exclude example.com/a v0.9.0", GoDirective::Require),
        ("replace example.com/a => ../local", GoDirective::Require),
    ];

    for (directives, expected) in cases {
        assert_eq!(require_directive(directives), expected, "{directives}");
    }
}

#[test]
fn targets_are_appended_after_the_directive_entries_in_source_order() {
    // The last four replaces are dead or filesystem ones and add no target.
    let content = "module m\n\n\
replace example.com/b => example.com/tb v2.0.0\n\n\
require (\n\texample.com/a v1.0.0\n\texample.com/b v1.0.0\n\texample.com/c v1.0.0\n)\n\n\
replace (\n\texample.com/a => example.com/ta v3.0.0\n)\n\n\
replace example.com/a v0.9.0 => example.com/dead v2.0.0\n\
replace example.com/b v0.9.0 => ../dead\n\
replace example.com/unused => example.com/dead v2.0.0\n\
replace example.com/c => ../local\n";

    for content in [content.to_owned(), content.replace('\n', "\r\n")] {
        assert_eq!(
            targets(&content),
            [
                ("example.com/tb".to_owned(), "v2.0.0".to_owned()),
                ("example.com/ta".to_owned(), "v3.0.0".to_owned()),
            ],
            "{content:?}"
        );
        let first_target = entries(&content)
            .iter()
            .position(|d| d.directive == GoDirective::ReplaceTarget)
            .expect("a target");
        assert!(
            entries(&content)[first_target..]
                .iter()
                .all(|d| d.directive == GoDirective::ReplaceTarget),
            "{content:?}"
        );
    }
}

fn parse_manifest(content: &str) -> Box<dyn ParsedManifest> {
    let ecosystem: Arc<dyn Ecosystem> =
        Arc::new(GoEcosystem::new(Arc::new(deps_core::HttpCache::new())));
    parse_manifest_now(&ecosystem, content, &uri()).expect("parse")
}

#[tokio::test]
async fn entries_carry_the_restriction_and_security_bulk_skip_of_their_directive() {
    let content = "module m\n\nrequire example.com/a v1.0.0\n\n\
replace example.com/a => example.com/t v2.0.0\n";

    for dep in entries(content) {
        let expected = match dep.directive {
            GoDirective::ReplaceTarget => Some(RewriteRestriction::ReplacementPin),
            GoDirective::Require => None,
            // `OverriddenRequire` and the selector directives, including the replaced side.
            _ => Some(RewriteRestriction::VersionSelector),
        };
        assert_eq!(dep.rewrite_restriction(), expected, "{dep:?}");
    }

    let mut skips = Vec::new();
    parse_manifest(content).for_each_formatted_dependency(&mut |bound| {
        let dep = bound.dependency();
        // The replaced side of an unversioned `replace` has no version.
        let Some(range) = dep.version_range() else {
            return;
        };
        let current = dep.version_requirement().expect("requirement");
        skips.push((
            range.start.line,
            bound
                .plan_verified_fix(range, current.as_str(), "v9.0.0")
                .map(|planned| planned.edit.new_text),
        ));
    });
    skips.sort_by_key(|(line, _)| *line);
    assert_eq!(
        skips,
        [
            (2, Err(VulnFixSkip::VersionSelector)),
            (4, Err(VulnFixSkip::ReplacementPin)),
        ]
    );
}

#[test]
fn hover_provenance_carries_the_override_of_the_require() {
    let content = "module m\n\nrequire example.com/a v1.0.0\n\nexclude example.com/a v1.0.0\n";
    let dep = entries(content)
        .into_iter()
        .find(|d| d.module_path_range.start.line == 2)
        .expect("the require entry");

    assert_eq!(
        GoFormatter.hover_provenance(&dep),
        Some(HoverProvenance::Overridden(VersionOverride::Excluded))
    );
}
