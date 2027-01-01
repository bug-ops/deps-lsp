//! Integration tests of `deps-go`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod acceptance_go_capabilities;
mod acceptance_go_mod_blocks;
mod acceptance_replace_types;
mod acceptance_replace_writers;
mod acceptance_workspace_replacement;
mod dependency_kind;
mod directive_rewrite;
mod incompatible_writers;
