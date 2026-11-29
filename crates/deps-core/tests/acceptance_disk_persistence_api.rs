//! #2207 acceptance (spec 051 T011, FR-010, NFR-001): the public persistence surface of
//! `HttpCache`. Disk is off until a caller sets it, and setting it performs no I/O.
//!
//! Persisting and restoring entries is covered by `deps-core`'s own unit tests: loopback hosts
//! are admitted to disk only under `cfg(test)`.

#![cfg(feature = "test-util")]
#![expect(clippy::expect_used, reason = "test code")]

use std::assert_matches;
use std::path::Path;
use std::time::Duration;

use deps_core::HttpCache;
use deps_core::cache::{FlushOutcome, PersistenceTarget};
use deps_core::net_policy::MapEnv;
use deps_core::policy_config::CachePersistence;

const DEADLINE: Duration = Duration::from_secs(2);

/// An environment whose every cache-root variable lies under `home`.
fn env_under(home: &Path) -> MapEnv {
    let home = home.to_str().expect("utf-8 temp dir");
    MapEnv::new()
        .with_var("HOME", home)
        .with_var("XDG_CACHE_HOME", home)
        .with_var("LOCALAPPDATA", home)
}

fn is_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).expect("read dir").next().is_none()
}

#[tokio::test]
async fn new_cache_is_memory_only() {
    let cache = HttpCache::new();

    assert_eq!(cache.persistence_target(), PersistenceTarget::Memory);
    assert_eq!(
        cache.flush_persistence(DEADLINE).await,
        FlushOutcome::Inactive
    );
}

#[tokio::test]
async fn memory_config_resolves_to_the_memory_target() {
    let home = tempfile::tempdir().expect("temp dir");
    let target = PersistenceTarget::from_config(CachePersistence::Memory, &env_under(home.path()));

    assert_eq!(target, PersistenceTarget::Memory);
}

#[tokio::test]
async fn disk_config_without_a_cache_root_falls_back_to_memory() {
    let target = PersistenceTarget::from_config(CachePersistence::Disk, &MapEnv::new());

    assert_eq!(target, PersistenceTarget::Memory);
}

#[tokio::test]
async fn setting_a_disk_target_creates_nothing_and_toggles_back() {
    let home = tempfile::tempdir().expect("temp dir");
    let target = PersistenceTarget::from_config(CachePersistence::Disk, &env_under(home.path()));
    assert_matches!(target, PersistenceTarget::Disk(_));
    let cache = HttpCache::new();

    cache.set_persistence(target.clone());
    assert_eq!(cache.persistence_target(), target);
    assert_eq!(
        cache.flush_persistence(DEADLINE).await,
        FlushOutcome::Drained
    );
    assert!(is_empty(home.path()), "no I/O before an eligible operation");

    cache.set_persistence(PersistenceTarget::Memory);
    assert_eq!(cache.persistence_target(), PersistenceTarget::Memory);
    assert_eq!(
        cache.flush_persistence(DEADLINE).await,
        FlushOutcome::Inactive
    );
    assert!(is_empty(home.path()));
}
