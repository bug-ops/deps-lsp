//! Integration tests of `deps-gitlab-ci`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod acceptance_unlocatable_include_notice;
mod dependency_kind;
