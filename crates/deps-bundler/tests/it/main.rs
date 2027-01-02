//! Integration tests of `deps-bundler`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod bundler_multiline_acceptance;
mod dependency_kind_acceptance;
mod version_order_proptest;
