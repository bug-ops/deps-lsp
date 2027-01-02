//! Integration tests of `deps-maven`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod acceptance_entity_refs_and_cdata_contexts;
mod acceptance_plugin_and_cdata;
mod dependency_kind_acceptance;
mod integration_tests;
mod reference_version_edit_fails_closed;
mod version_order_proptest;
