//! Integration tests of `deps-lsp`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

// Rust 1.102 beta overflows the default limit while proving the server futures `Send` (#2740).
#![recursion_limit = "256"]
#![expect(
    clippy::duplicate_mod,
    reason = "each module loads its own instance of a shared helper, so unused items are judged per module"
)]

mod acceptance_batch11_fallback_search_lsp;
mod acceptance_cache_persistence_wiring;
mod acceptance_catalog_new_build_script_lsp;
mod acceptance_catalog_reroute;
mod acceptance_code_actions_superseded;
mod acceptance_completion_currency;
mod acceptance_freshness_hold_surfaces;
mod acceptance_go_latest_module_path_lsp;
mod acceptance_go_older_targets_lsp;
mod acceptance_nuget_cpm_watched_config_lsp;
mod acceptance_operator_login_lsp;
mod acceptance_pypi_quarantined_lsp;
mod acceptance_release_checks_holdout_lsp;
mod acceptance_release_checks_lsp;
mod catalog_zero_entries_notice;
mod cold_start_unrouted_quiet;
mod diagnostics_parity;
mod did_change_reopen_race;
mod did_change_version_order;
mod endpoint_invariant;
mod gha_osv_fix_target_probes_lsp_acceptance;
mod gossip_settle_config;
mod gradle_dynamic_watches_lsp_acceptance;
mod loading_indicator_e2e;
mod lsp_integration;
mod native_cooldown_npm_republish;
mod native_cooldown_npm_surfaces;
mod native_cooldown_runtime;
mod native_cooldown_surfaces;
mod native_cooldown_uv_surfaces;
mod notification_ordering;
mod operator_index_opt_in;
mod package_suppression_surfaces;
mod public_api_paths;
mod release_checks_range_build;
mod settings_declared_catalog_lsp;
mod unsupported_change_during_open_quiet;
mod update_all_substitute_edit;
