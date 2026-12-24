//! Acceptance tests (tester-owned) for #710 / spec 109: the `deps-mcp` binary driven over stdio.
//!
//! Black box on purpose: only the binary, its `--workspace-root` / `--config` flags and the MCP
//! wire contract are used. Registry and OSV traffic goes to `mockito`, or is disabled with
//! `network.offline = true`; a dead `HTTPS_PROXY` keeps anything else from leaving the machine.
//! GitHub mocks need `DEPS_GITHUB_BASE_URL`, honoured only with the `test-util` feature.

#![expect(clippy::expect_used, reason = "test code")]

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
#[cfg(feature = "test-util")]
mod routing_batch;
#[cfg(feature = "test-util")]
mod routing_holdout;
