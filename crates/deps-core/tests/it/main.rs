//! Integration tests of `deps-core`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod acceptance_batch11_endpoint;
mod acceptance_claim_bound;
mod acceptance_disk_persistence_api;
mod acceptance_git_tag_revision_order;
mod acceptance_library_docs_blocks;
mod acceptance_library_docs_blocks_holdout;
mod acceptance_library_docs_sanitize;
mod acceptance_library_docs_sanitize_holdout;
mod acceptance_library_docs_sanitize_omitted;
mod acceptance_library_docs_sanitize_omitted_holdout;
mod acceptance_mtime_cache_lru;
mod acceptance_osv_invalid_record;
mod acceptance_persistence_default;
mod acceptance_private_registry_skip;
mod acceptance_release_ages;
mod acceptance_requirement_gate;
mod acceptance_rewrite_restriction;
mod acceptance_workspace_limited_fetch;
mod cache_persistence_config;
mod cross_major_siblings;
mod dependency_kind_acceptance;
mod deserialize_toml_checked;
mod exemption_containment_boundaries;
mod fetch_versions_macro;
mod format_duration_bucket;
mod fs_probe_bytes_acceptance;
mod fs_probe_persist;
mod fs_probe_windows_reparse_acceptance;
mod gradle_layout_acceptance;
mod hash_fnv1a64_acceptance;
mod json_ast_string_literal_span;
mod lockfile_single_scan;
mod native_cooldown_exemption_limits;
mod native_cooldown_exemptions;
mod native_cooldown_limits;
mod native_cooldown_scope;
mod native_cooldown_types;
mod native_cooldown_yarn_uv_types;
mod operator_exemptions_containment;
mod operator_exemptions_file;
mod osv_endpoint_acceptance;
mod probe_dependency_compile_fail;
mod publish_time_demand;
mod publish_time_demand_default;
mod recognised_requirement_compile_fail;
mod redacting_debug_compile_fail;
mod star_glob_acceptance;
