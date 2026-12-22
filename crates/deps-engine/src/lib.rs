// `setup::register_ecosystems` constructs every feature-enabled ecosystem's registry client
// and formatter behind a boxed `Ecosystem` trait object; proving the resulting `Send` bound
// across 14 crates' own `get_latest_matching`-style implementations has, in the crate this
// module was moved from, occasionally exceeded rustc's default recursion limit, downgrading a
// previously-silent trait-solver retry into `recursion_depth_exceeding_limit` under `-D
// warnings` (rust-lang/rust#159228). Same class of fix as deps-cargo (#745), deps-nuget
// (#696), deps-swift (#673), deps-composer, and deps-lsp (issue #1058, this module's origin).
#![recursion_limit = "256"]

//! The workspace's composition root.
//!
//! Wires every feature-enabled `deps-<ecosystem>` crate's [`deps_core::ecosystem::Ecosystem`]
//! implementation into a [`deps_core::EcosystemRegistry`].
//!
//! This crate exists only because Cargo forbids a cycle: `deps-core` cannot depend on any
//! `deps-<ecosystem>` crate, since all 14 already depend on `deps-core`. Every driving adapter
//! (`deps-lsp`, `deps-cli`, `deps-mcp`) depends on `deps-engine` instead of
//! reimplementing ecosystem registration itself — see `specs/062-cli-check-mode/
//! architecture-decision.md` for the full design rationale (issue #1058).
//!
//! Six modules:
//!
//! - [`setup`] — the composition root itself: `EcosystemRuntime`, `register_ecosystems`, and
//!   the ~110 concrete ecosystem types re-exported for convenience, moved verbatim from
//!   `deps-lsp/src/lib.rs`.
//! - [`classify`] — the pure dependency-classification layer (in-use-version/lockfile
//!   resolution, OSV scan-target and fix-target-verification decisions, registry fetch
//!   fan-out, and outcome-merging helpers), moved from `deps-lsp`'s `document/` module
//!   (issue #1059) so `deps-cli` reaches the same verdicts as `deps-lsp` without reimplementing
//!   any of it.
//! - [`manifest_probe`] — manifest recognition that needs no registry or policy (#2182).
//! - [`probe`] — the PreFetch/PostFetch background-probe sequence the CLI and the server share.
//! - [`progress`] — a driving-adapter-agnostic progress-reporting port fetch tasks report
//!   through, also moved from `deps-lsp` as part of #1059.
//! - [`routing`] — whether a package name may be sent to a public registry, given what the
//!   project and the operator configure.

pub mod classify;
pub mod library_docs;
pub mod manifest_probe;
pub mod probe;
pub mod progress;
pub mod routing;
pub mod setup;

#[cfg(test)]
mod persist_hosts;
/// Minimal, network-free test doubles for [`deps_core::ecosystem::Ecosystem`].
///
/// See the module's own doc for what it exposes and why. Mirrors `deps-core`'s own
/// `test_util` module's `#[cfg(any(test, feature = "test-util"))]` gate.
#[cfg(any(test, feature = "test-util"))]
pub mod test_util;
#[cfg(test)]
mod trust_consistency;
