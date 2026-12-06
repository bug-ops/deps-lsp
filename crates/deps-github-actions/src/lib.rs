// Nested `tokio::join!`/`MaybeDone` coercion in `get_versions_with` can exceed rustc's
// default recursion limit proving the `Send` bound (rust-lang/rust#159228); same fix as
// deps-swift (#673) and deps-nuget.
#![recursion_limit = "256"]

//! GitHub Actions ecosystem support for deps-lsp.
//!
//! Provides LSP features for `.github/workflows/*.yml`/`*.yaml` workflow files, and for
//! `action.yml`/`action.yaml` composite/Docker/JavaScript action manifests (a repository
//! root, or `.github/actions/<name>/`, issue #706):
//! - Version autocomplete and hover for `uses: owner/repo@ref` steps
//! - Diagnostics and code actions for outdated tag pins and SHA-with-comment pins
//! - GitHub tags API for version discovery, with per-repository commit SHA resolution
//!
//! # Flavors
//!
//! The same ecosystem type also serves `.pre-commit-config.yaml` (`repo:` + `rev:`) through
//! [`GitTagsFlavor::PreCommit`] (#575). Both flavors resolve `owner/repo` against one
//! [`GithubActionsRegistry`], so its cache, rate gate, tag index, `github-actions` log target
//! and circuit-breaker attribution cover the shared GitHub tags endpoint for both.
//!
//! # Pin contract
//!
//! | `uses:` form | `version_range` spans | `version_requirement()` | `version_literal()` |
//! |---|---|---|---|
//! | `actions/checkout@v4` | `v4` | `v4` | `None` |
//! | `…@v4.2.0` / `…@4.2.0` | the tag | same | `None` |
//! | `…@<40hex> # v4.2.0` | `<40hex> # v4.2.0` | `v4.2.0` (from the comment) | the raw span |
//! | `…@<40hex>` (no comment) | `<40hex>` | `<40hex>` | `None` |
//! | `…@main` | `main` | `main` | `None` |
//! | `./local`, `docker://x:1`, a reusable-workflow call | `None` | `None` | `None` |
//!
//! Reusable-workflow calls (`owner/repo/.github/workflows/x.yml@ref`) are recognized and
//! their `owner/repo` truncated for display, but treated as non-resolvable — same shape as
//! `./local`/`docker://` — because the referenced workflow's version and the host repo's
//! release tags are not reliably the same thing (see `parser` module docs).

#[cfg(test)]
mod breaker_tests;
pub mod ecosystem;
pub mod flavor;
pub mod formatter;
pub mod parser;
pub mod precommit;
pub mod registry;
pub mod types;

pub use ecosystem::GithubActionsEcosystem;
pub use flavor::GitTagsFlavor;
pub use formatter::GithubActionsFormatter;
pub use parser::parse_workflow_yaml;
pub use precommit::parse_precommit_config;
pub use registry::{GithubActionsRegistry, RepositoryIndexes};
pub use types::{
    GithubActionsDependency, GithubActionsParseResult, GithubActionsVersion, MutableWorkflowRef,
    PinStyle, ShaComment,
};

pub use deps_core::lsp_helpers::ClosingDelimiters;

/// Stable [`tower_lsp_server::ls_types::Diagnostic::code`] for the mutable-ref-pin
/// diagnostic (issue #473).
///
/// Flags a `uses:` step pinned to a tag rather than a full commit SHA, a supply-chain
/// hardening recommendation distinct from the outdated-version check.
///
/// Defined in `deps-core` next to [`deps_core::diagnostic::DiagnosticKind::MutableRefPin`],
/// which derives it; re-exported here because code-action `data.diagnostic_codes` still names it.
pub use deps_core::diagnostic::GITHUB_ACTIONS_MUTABLE_REF_PIN_DIAGNOSTIC_CODE as MUTABLE_REF_PIN_DIAGNOSTIC_CODE;

/// Stable [`tower_lsp_server::ls_types::Diagnostic::code`] for the SHA-comment-mismatch
/// diagnostic (issue #1722), shared with every ecosystem through `deps-core`.
pub use deps_core::lsp_helpers::SHA_COMMENT_MISMATCH_DIAGNOSTIC_CODE;

/// Whether `name` matches the `owner/repo` GitHub identifier shape this crate accepts:
/// `[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+`, with neither segment being exactly `.`/`..` (see
/// [`deps_core::is_dot_segment`]).
///
/// Shared by `registry::validate_owner_repo` (a credential-bearing fetch-URL gate) and
/// `formatter::GithubActionsFormatter::package_url` (a display-URL gate). Delegates to
/// [`deps_core::github::is_valid_github_identity`], shared with `deps-swift` so both
/// GitHub-tags-backed crates cannot drift apart on what counts as a valid identity (#472).
///
/// # Examples
///
/// ```
/// use deps_github_actions::is_valid_github_identity;
///
/// assert!(is_valid_github_identity("actions/checkout"));
/// assert!(!is_valid_github_identity("not-a-valid-identifier"));
/// assert!(!is_valid_github_identity("owner/.."));
/// ```
pub use deps_core::github::is_valid_github_identity;
