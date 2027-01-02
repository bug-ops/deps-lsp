//! Integration tests of `deps-npm`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

#![expect(
    clippy::duplicate_mod,
    reason = "each module loads its own instance of a shared helper, so unused items are judged per module"
)]

mod acceptance_bun_yarn_catalog_usage;
mod acceptance_declared_packument_limit;
mod acceptance_large_packuments;
mod acceptance_patch_exec_protocol;
mod alias_version_edit_fails_closed;
mod bun_yarn_catalogs;
mod dependency_kind_acceptance;
mod diagnostics_ignore;
mod in_use_selection;
mod lens_batch_real_parser;
mod native_cooldown_bun;
mod native_cooldown_npm;
mod native_cooldown_pnpm;
mod native_cooldown_repository_scope;
mod native_cooldown_warn_once;
mod native_cooldown_yarn;
mod native_publish_times;
mod owner_aware_selection;
