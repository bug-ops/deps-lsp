// `PypiRegistry::get_latest_matching`'s boxed-future coercion nests deep enough that rustc's
// default recursion limit can't always prove the resulting `Send` bound, turning a silent
// trait-solver retry into a hard `recursion_depth_exceeding_limit` error under the fuzz CI
// job's `-D warnings` (rust-lang/rust#159228). Same fix as deps-cargo/nuget/swift/composer.
#![recursion_limit = "256"]

//! PyPI/Python support for deps-lsp.
//!
//! This crate provides parsing, validation, and registry client functionality
//! for Python dependency management in `pyproject.toml` files (PEP 621 and
//! Poetry formats) and in `requirements.txt`/`constraints.txt` files (pip's
//! requirements file format).
//!
//! # Features
//!
//! - **PEP 621 Support**: Parse `[project.dependencies]` and `[project.optional-dependencies]`
//! - **Poetry Support**: Parse `[tool.poetry.dependencies]` and `[tool.poetry.group.*.dependencies]`
//! - **requirements.txt / constraints.txt Support**: Parse pip's line-oriented requirements
//!   file format, including comments, continuations, per-requirement options, and includes
//! - **PEP 508 Parsing**: Handle complex dependency specifications with extras and markers
//! - **PEP 440 Versions**: Validate and compare Python version specifiers
//! - **PEP 503 Name Normalization**: One canonical normalizer ([`name::normalize`]) shared by
//!   registry lookups, the formatter, and lock file parsing
//! - **PyPI API Client**: Fetch package metadata from PyPI JSON API with HTTP caching
//!
//! # Architecture
//!
//! deps-pypi follows the same architecture as deps-cargo and deps-npm:
//! - **Types**: `PypiDependency`, `PypiVersion`, `PypiPackage` with LSP range tracking
//! - **Parser**: Parse both PEP 621 and Poetry formats using `toml-span`
//! - **Registry**: PyPI JSON API client with HTTP caching
//! - **Error Handling**: Typed errors with `thiserror`
//!
//! # Examples
//!
//! ## Parsing pyproject.toml
//!
//! ```no_run
//! use deps_pypi::PypiParser;
//! use url::Url;
//!
//! let content = r#"
//! [project]
//! dependencies = [
//!     "requests>=2.28.0,<3.0",
//!     "flask[async]>=3.0",
//! ]
//! "#;
//!
//! let parser = PypiParser::new();
//! let uri = Url::from_file_path("/project/pyproject.toml").unwrap();
//! let result = parser.parse_content(content, &uri).unwrap();
//!
//! assert_eq!(result.dependencies.len(), 2);
//! assert_eq!(result.dependencies[0].name, "requests");
//! assert_eq!(result.dependencies[1].extras, vec!["async"]);
//! ```
//!
//! ## Fetching versions from PyPI
//!
//! ```no_run
//! use deps_pypi::PypiRegistry;
//! use deps_core::HttpCache;
//! use std::sync::Arc;
//!
//! # #[tokio::main]
//! # async fn main() {
//! let cache = Arc::new(HttpCache::new());
//! let registry = PypiRegistry::new(cache);
//!
//! let versions = registry.get_versions("requests").await.unwrap();
//! assert!(!versions.is_empty());
//!
//! let latest = registry
//!     .get_latest_matching("requests", ">=2.28.0,<3.0")
//!     .await
//!     .unwrap();
//! assert!(latest.is_some());
//! # }
//! ```
//!
//! ## Supported Formats
//!
//! ### PEP 621 (Standard)
//!
//! ```toml
//! [project]
//! dependencies = [
//!     "requests>=2.28.0,<3.0",
//!     "flask[async]>=3.0",
//!     "numpy>=1.24; python_version>='3.9'",
//! ]
//!
//! [project.optional-dependencies]
//! dev = ["pytest>=7.0", "mypy>=1.0"]
//! ```
//!
//! ### Poetry
//!
//! ```toml
//! [tool.poetry.dependencies]
//! python = "^3.9"
//! requests = "^2.28.0"
//! flask = {version = "^3.0", extras = ["async"]}
//!
//! [tool.poetry.group.dev.dependencies]
//! pytest = "^7.0"
//! mypy = "^1.0"
//! ```

pub mod config;
pub mod ecosystem;
/// PyPI/pyproject.toml-specific error types.
pub mod error;
/// Version formatting and comparison for PyPI (PEP 440 specifiers).
pub mod formatter;
mod hatch;
pub mod lockfile;
pub mod name;
mod native;
pub mod parser;
pub mod registry;
mod requirement;
mod search;
mod simple_html;
/// Domain types for PyPI dependencies (parsed manifest entries, PyPI JSON API versions).
pub mod types;

pub use config::{PypiIndexConfig, PypiIndexUrl};
pub use ecosystem::PypiEcosystem;
pub use error::{Pep508ParseError, PypiError, Result};
pub use formatter::PypiFormatter;
pub use lockfile::PypiLockParser;
// Wrapper exposed only under non-default `fuzzing` feature (#1404) so `fuzz/`'s
// `toml_lockfiles` target can reach the otherwise-private lock-file parser; mirrors
// `deps-gradle`'s `fuzz_parse_pom_licenses`.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use lockfile::{fuzz_parse_pdm_lock, fuzz_parse_pipfile_lock, fuzz_parse_pypi_lock};
pub use parser::PypiParser;
pub use registry::{DEFAULT_REGISTRY_BASES, PypiRegistry, package_url};
pub use types::{
    PypiDependency, PypiDependencySection, PypiDependencySource, PypiPackage, PypiVersion,
};
