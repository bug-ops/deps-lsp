//! Integration tests of `deps-dart`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod acceptance_invalid_dependency_values;
mod acceptance_wrong_section_invalid_budget;
mod dependency_kind_acceptance;
