//! Acceptance tests (tester-owned) for #2194: entries inside `replace (` and `exclude (` blocks
//! mean the same as their single-line forms.

#![expect(clippy::expect_used, reason = "test code")]

use deps_core::parser::DependencySource;
use deps_go::{GoDependency, parse_go_mod};

fn parse(body: &str) -> Vec<GoDependency> {
    let uri = url::Url::parse("file:///project/go.mod").expect("uri");
    let content = format!("module m\n\ngo 1.22\n\nrequire example.com/lib v1.0.0\n\n{body}");
    parse_go_mod(&content, &uri).expect("parse").dependencies
}

fn shape(dependencies: &[GoDependency]) -> Vec<String> {
    dependencies
        .iter()
        .map(|d| {
            format!(
                "{} {:?} {:?} {:?}",
                d.module_path.as_str(),
                d.version.as_ref().map(deps_core::VersionReq::as_str),
                d.directive,
                d.source
            )
        })
        .collect()
}

// #2194
#[test]
fn replace_block_entry_makes_the_requirement_a_local_path() {
    let block = parse("replace (\n\texample.com/lib => ../lib\n)\n");

    assert!(
        block
            .iter()
            .all(|d| matches!(d.source, DependencySource::Path { .. })),
        "{:?}",
        shape(&block)
    );
    assert_eq!(
        shape(&block),
        shape(&parse("replace example.com/lib => ../lib\n"))
    );
}

// #2194
#[test]
fn exclude_block_entries_are_read_like_single_line_excludes() {
    let block = parse("exclude (\n\texample.com/lib v1.1.0\n\texample.com/other v0.2.0\n)\n");
    let lines = parse("exclude example.com/lib v1.1.0\nexclude example.com/other v0.2.0\n");

    assert_eq!(shape(&block), shape(&lines));
}
