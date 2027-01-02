//! Integration tests of `deps-gradle`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod acceptance_governing_filters;
mod acceptance_unclosed_call;
mod acceptance_wrong_section_invalid_budget;
mod catalog_short_notation_acceptance;
mod dependency_kind_acceptance;
mod gradle_buildscript_lockfile;
mod gradle_legacy_lockfile;
mod gradle_lock_set_single_scan;
mod gradle_lockfile;
mod gradle_lockfile_catalog_layout;
mod gradle_lockfile_edge_cases;
mod gradle_lockfile_scaling;
mod gradle_remote_and_deep_settings_acceptance;
mod integration_tests;
mod invalid_declarations_acceptance;
mod plugins_catalog_acceptance;
mod settings_catalog_hardening_acceptance;
mod settings_catalog_scanner_acceptance;
mod settings_declared_catalog_acceptance;
