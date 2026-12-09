// `get_versions`'s boxed-future coercion nests deep enough through `tokio::join!`/`MaybeDone`
// that rustc's default recursion limit can fail to prove the `Send` bound, which the #673 fuzz
// CI's `-D warnings` build turns into a hard error (rust-lang/rust#159228).
#![recursion_limit = "256"]

//! Swift Package Manager ecosystem support for deps-lsp.
//!
//! Provides LSP features for `Package.swift` files:
//! - Version autocomplete from GitHub tags
//! - Inlay hints showing latest versions
//! - Hover tooltips with package metadata
//! - Code actions to update versions
//! - Diagnostics for unknown packages
//! - SE-0292 package registries for `.package(id:)` dependencies, configured through
//!   `registries.json` ([`config`])
//!
//! Uses regex-based parsing (no Swift toolchain required) and GitHub API
//! for package discovery. Compatible with WASM (Zed extension) targets.

mod auth;
pub mod config;
pub mod ecosystem;
pub mod formatter;
mod keychain;
pub mod lockfile;
mod package_location;
mod package_registry;
pub mod parser;
mod published_at;
pub mod registry;
mod scm;
#[cfg(test)]
mod scm_answer_tests;
mod scm_memo;
#[cfg(test)]
mod scm_tests;
pub mod types;
mod xcode_defaults;

pub use auth::{SwiftCredential, SwiftCredentialSource, SwiftRegistryAuth};
pub use config::SwiftParseContext;
pub use ecosystem::SwiftEcosystem;
pub use formatter::SwiftFormatter;
pub use lockfile::SwiftLockParser;
// Wrapper exposed only under non-default `fuzzing` feature (#1404) so `fuzz/`'s
// `json_lockfiles` target can reach the otherwise-private lock-file parser; mirrors
// `deps-gradle`'s `fuzz_parse_pom_licenses`.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use lockfile::fuzz_parse_package_resolved;
pub use parser::{SwiftParseResult, parse_package_swift, parse_package_swift_with_context};
pub use registry::SwiftRegistry;
pub use scm::{ScmLookupUrl, ScmSwizzleMode, ScmToRegistryHandle, SwiftRequirementForm};
pub use types::{SwiftDependency, SwiftPackage, SwiftVersion};

/// Whether `name` matches the `owner/repo` GitHub identifier shape this crate accepts.
///
/// Shared by `registry::validate_owner_repo` (a credential-bearing fetch-URL gate) and
/// `formatter::is_valid_owner_repo` (a display-URL gate), so the two predicates cannot
/// drift out of sync on what counts as a valid identity. Delegates to
/// [`deps_core::github::is_valid_github_identity`], shared with `deps-github-actions`
/// (#472).
pub(crate) fn is_valid_github_identity(name: &str) -> bool {
    deps_core::github::is_valid_github_identity(name)
}
