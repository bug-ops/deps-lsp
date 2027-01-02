//! Integration tests of `deps-nuget`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod acceptance_cpm_rename_gating;
mod acceptance_float_forms;
mod acceptance_major_star_floor;
mod acceptance_major_star_floor_holdout;
mod acceptance_update_and_version_override;
mod bounded_requirement_resolution_acceptance;
mod dependency_kind;
mod integration_tests;
mod report_only_spans;
mod version_order_proptest;
mod vulnerability_fix_integration;
