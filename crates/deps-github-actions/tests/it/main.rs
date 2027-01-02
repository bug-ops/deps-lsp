//! Integration tests of `deps-github-actions`, one module per file of this directory.
//!
//! They share one test target, because every extra target links the whole dependency tree
//! again (#2741, #2742).

mod actions_lock_transitive_acceptance;
mod dependency_kind;
mod floating_pin_in_use;
mod precommit_flavor;
