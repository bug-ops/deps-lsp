//! #2208 acceptance (spec 051 T014): disk persistence is the configuration default, can be
//! switched off, and `HttpCache` itself stays memory-only until an adapter sets it.

use deps_core::policy_config::{CacheConfig, CachePersistence};

fn config(json: &str) -> serde_json::Result<CacheConfig> {
    serde_json::from_str(json)
}

#[test]
fn persistence_defaults_to_disk() {
    assert_eq!(CachePersistence::default(), CachePersistence::Disk);
    assert_eq!(CacheConfig::default().persistence, CachePersistence::Disk);
    assert_eq!(
        config("{}").map(|c| c.persistence).ok(),
        Some(CachePersistence::Disk)
    );
}

#[test]
fn persistence_can_be_set_to_memory() {
    assert_eq!(
        config(r#"{"persistence": "memory"}"#)
            .map(|c| c.persistence)
            .ok(),
        Some(CachePersistence::Memory)
    );
}

#[test]
fn unknown_persistence_value_is_rejected() {
    assert!(config(r#"{"persistence": "Disk"}"#).is_err());
    assert!(config(r#"{"persistence": "none"}"#).is_err());
}
