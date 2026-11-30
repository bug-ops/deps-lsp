//! #2208 acceptance (spec 051 T015): a language server turns disk persistence on from its
//! environment, without any configuration, and does no I/O before it is needed.

#![expect(clippy::expect_used, reason = "test code")]

use std::assert_matches;
use std::path::Path;

use deps_core::cache::PersistenceTarget;
use deps_core::net_policy::MapEnv;
use deps_core::policy_config::CachePersistence;
use deps_lsp::document::ServerState;

fn env_under(home: &Path) -> MapEnv {
    let home = home.to_str().expect("utf-8 temp dir");
    MapEnv::new()
        .with_var("HOME", home)
        .with_var("XDG_CACHE_HOME", home)
        .with_var("LOCALAPPDATA", home)
}

#[tokio::test]
async fn server_state_persists_under_the_cache_root_of_its_environment() {
    let home = tempfile::tempdir().expect("temp dir");
    let env = env_under(home.path());

    let state = ServerState::from_env_source(&env);

    let expected = PersistenceTarget::from_config(CachePersistence::Disk, &env);
    assert_matches!(expected, PersistenceTarget::Disk(_));
    assert_eq!(state.cache.persistence_target(), expected);
    assert!(
        std::fs::read_dir(home.path())
            .expect("read dir")
            .next()
            .is_none(),
        "constructing the state creates nothing"
    );
}

#[tokio::test]
async fn server_state_without_a_cache_root_stays_in_memory() {
    let state = ServerState::from_env_source(&MapEnv::new());

    assert_eq!(state.cache.persistence_target(), PersistenceTarget::Memory);
}
