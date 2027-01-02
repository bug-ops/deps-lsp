//! Acceptance test (tester-owned) for #2218: an `include:` entry whose value cannot be located in
//! the source text is reported instead of being dropped silently.

use deps_core::InvalidDeclarationReason;
use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};
use deps_gitlab_ci::{GitlabInstanceHost, parse_gitlab_ci_yaml};
use std::sync::{Arc, RwLock};

#[test]
fn include_with_an_escaped_double_quoted_project_is_reported_as_unsupported() {
    let content =
        "include:\n  - project: \"gitlab-org/git\\x6cab\"\n    ref: v1.0.0\n    file: a.yml\n";
    let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
    let host = GitlabInstanceHost::new(
        Arc::new(RwLock::new(None)),
        Arc::new(RegistryAccessPolicy::new(
            WorkspaceRegistryAccess::PublicOnly,
        )),
    );
    let uri = deps_core::test_util::test_uri("/repo/.gitlab-ci.yml");

    let result = parse_gitlab_ci_yaml(content, &uri, &policy, &host).expect("parse");

    assert!(result.dependencies.is_empty(), "nothing is checkable here");
    let reasons: Vec<_> = result
        .invalid_declarations
        .iter()
        .map(|o| o.reason)
        .collect();
    assert_eq!(reasons, [InvalidDeclarationReason::UnsupportedValue]);
    let line = result.invalid_declarations[0].range.start.line;
    assert!(
        (1..=3).contains(&line),
        "the notice sits on the include entry, got line {line}"
    );
}
