//! Integration tests of `deps-swift`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod dependency_kind;
mod integration_tests;
