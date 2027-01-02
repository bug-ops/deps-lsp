//! Integration tests of `deps-deno`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod acceptance_npm_publish_times;
mod deno_lockfile;
mod deno_lockfile_edge_cases;
mod dependency_kind;
