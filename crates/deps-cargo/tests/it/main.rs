//! Integration tests of `deps-cargo`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod acceptance_wrong_section_invalid_budget;
mod alternate_registry_test;
mod config_test;
mod dependency_kind_acceptance;
mod native_cooldown_config;
mod native_cooldown_review;
mod native_cooldown_sinks;
mod native_cooldown_warnings;
mod native_cooldowns_by_name;
mod registry_credentials;
mod source_replace_test;
