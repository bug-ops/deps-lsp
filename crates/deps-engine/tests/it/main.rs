//! Integration tests of `deps-engine`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod acceptance_batch11_name_search;
mod acceptance_batch11_name_search_holdout;
mod acceptance_batch11_operator_hover;
mod acceptance_go_incompatible_hover;
mod acceptance_go_replace;
mod acceptance_msbuild_listing_memo;
mod acceptance_msbuild_listing_memo_holdout;
mod acceptance_nuget_update_override_edits;
mod acceptance_requirement_gate;
mod acceptance_requirement_gate_holdout;
mod batched_fallback_guard;
mod dependency_budget_conformance;
mod git_ref_ahead;
mod go_replace_findings;
mod go_selector_findings;
mod go_selector_hover;
mod go_versioned_replace;
mod gradle_catalog_routing;
mod indirect_version_diagnostic_note;
mod nuget_candidate_edits;
mod nuget_unresolved_candidate_notice;
mod osv_non_public_routes;
mod osv_unverified_registry;
mod osv_unverified_registry_routes;
mod prerelease_pin_ahead;
mod requirement_grammar_corpus;
mod swift_scm_swizzle;
mod unsatisfiable_recognition_gate;
