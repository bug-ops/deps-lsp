// Boxed-future `Send`-bound proof through `get_latest_matching_from`'s `tokio::join!`/
// `MaybeDone` chain can exceed rustc's default recursion limit, hard-erroring under fuzz
// CI's `-D warnings` (rust-lang/rust#159228). Same fix as deps-nuget (#696), deps-swift (#673).
#![recursion_limit = "256"]

//! Cargo.toml parsing and crates.io integration.
//!
//! This crate provides Cargo-specific functionality for the deps-lsp server,
//! including TOML parsing, dependency extraction, and crates.io registry
//! integration via the sparse index protocol.
//!
//! # Features
//!
//! - Parsing `Cargo.toml` dependencies with position tracking
//! - Fetching version data from crates.io sparse index
//! - Supporting registry, git, and path dependencies
//! - Workspace inheritance (`workspace = true`)
//!
//! # Examples
//!
//! ```
//! use deps_cargo::{CargoDependency, CratesIoRegistry};
//!
//! let _deps: Vec<CargoDependency> = vec![];
//! ```

pub mod config;
pub mod ecosystem;
/// Version formatting and comparison for Cargo (SemVer caret ranges).
pub mod formatter;
pub mod lockfile;
pub mod parser;
pub mod registry;
pub mod sparse;
/// Domain types for Cargo dependencies (parsed `Cargo.toml` entries, crates.io versions).
pub mod types;

pub use config::{
    CargoConfig, CargoIndexKind, Provenance, RegistryCredentials, RegistryIndex,
    ResolvedRegistryEntry,
};
pub use ecosystem::CargoEcosystem;
pub use formatter::CargoFormatter;
pub use lockfile::CargoLockParser;
// Wrapper exposed only under non-default `fuzzing` feature (#1404) so `fuzz/`'s
// `toml_lockfiles` target can reach the otherwise-private `Cargo.lock` parser; mirrors
// `deps-gradle`'s `fuzz_parse_pom_licenses`.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use lockfile::fuzz_parse_cargo_lock;
pub use parser::{CargoParseResult, parse_cargo_toml};
pub use registry::{CargoRegistry, CratesIoRegistry, DEFAULT_REGISTRY_BASES, crate_url};
pub use sparse::SparseIndexClient;
pub use types::{
    CargoDependency, CargoDependencySection, CargoVersion, CrateInfo, DependencySource,
};
