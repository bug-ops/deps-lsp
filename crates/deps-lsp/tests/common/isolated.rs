//! A server state that cannot reach the developer's disk cache, for in-process tests.
//!
//! Integration tests link the library without `cfg(test)`, so `ServerState::new()` would
//! persist what they fetch.

use deps_core::net_policy::MapEnv;
use deps_lsp::document::ServerState;

/// A state without a cache root or registry environment.
pub(crate) fn isolated_state() -> ServerState {
    ServerState::from_env_source(&MapEnv::new())
}
