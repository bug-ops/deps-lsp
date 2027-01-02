//! Integration tests of `deps-mcp`, one module per file of this directory. They share one test
//! target, because every extra target links the whole dependency tree again (#2741, #2742).
//!
//! The modules listed first are the acceptance tests (tester-owned) for #710 / spec 109: the
//! `deps-mcp` binary driven over stdio.
//!
//! Black box on purpose: only the binary, its `--workspace-root` / `--config` flags and the MCP
//! wire contract are used. Registry and OSV traffic goes to `mockito`, or is disabled with
//! `network.offline = true`; a dead `HTTPS_PROXY` keeps anything else from leaving the machine.
//! GitHub mocks need `DEPS_GITHUB_BASE_URL`, honoured only with the `test-util` feature.

#![expect(clippy::expect_used, reason = "test code")]
// A second helper instance exists only with one of the modules listed last.
#![cfg_attr(
    all(
        feature = "test-util",
        any(feature = "cargo", feature = "maven", feature = "pypi")
    ),
    expect(
        clippy::duplicate_mod,
        reason = "each module loads its own instance of a shared helper, so unused items are judged per module"
    )
)]

mod harness;

mod check_manifest;
mod containment;
mod explain_advisory;
mod protocol;
mod resolve_latest;

#[cfg(all(
    feature = "test-util",
    any(feature = "npm", feature = "nuget", feature = "swift")
))]
mod batch;
#[cfg(feature = "test-util")]
mod github;
#[cfg(all(feature = "go", feature = "test-util"))]
mod go_resolve;
#[cfg(feature = "test-util")]
mod library_docs;
#[cfg(feature = "test-util")]
mod nuget_latest;
#[cfg(all(feature = "test-util", feature = "pypi"))]
mod public_index_login;
#[cfg(feature = "test-util")]
mod routing_batch;
#[cfg(feature = "test-util")]
mod routing_holdout;

mod acceptance_batch11_operator_docs_mcp;
mod acceptance_gradle_mirror_mcp;
mod acceptance_index_access_unchanged_holdout_mcp;
mod acceptance_index_source_unread_holdout_mcp;
mod acceptance_index_source_unread_mcp;
mod acceptance_resolve_operator_cargo_mcp;
mod acceptance_resolve_operator_holdout_mcp;
mod acceptance_resolve_operator_index_mcp;
mod maven_build_per_declaration_mcp;
