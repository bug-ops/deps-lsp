//! The `impl_registry_versions_method!(fetch_versions)` arm forwards the query's `freshness`
//! to the inherent `get_versions_with`, and `fetch_versions` is reachable through `dyn Registry`.

#![cfg(feature = "test-util")]

use std::sync::atomic::{AtomicUsize, Ordering};

use deps_core::test_util::MockVersion;
use deps_core::{
    DependencySource, FreshnessSettings, PackageName, PublishTimeDemand, Registry, Result,
    VersionQuery,
};

#[derive(Default)]
struct RecordingRegistry {
    enabled_fetches: AtomicUsize,
    disabled_fetches: AtomicUsize,
}

impl RecordingRegistry {
    async fn get_versions(&self, name: &str) -> Result<Vec<MockVersion>> {
        self.get_versions_with(name, FreshnessSettings::Disabled)
            .await
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the macro awaits the inherent method"
    )]
    async fn get_versions_with(
        &self,
        _name: &str,
        freshness: FreshnessSettings,
    ) -> Result<Vec<MockVersion>> {
        let counter = if freshness.is_enabled() {
            &self.enabled_fetches
        } else {
            &self.disabled_fetches
        };
        counter.fetch_add(1, Ordering::Relaxed);
        Ok(vec![MockVersion::new("1.0.0")])
    }
}

impl Registry for RecordingRegistry {
    deps_core::impl_registry_versions_method!(get_versions);
    deps_core::impl_registry_versions_method!(fetch_versions);

    fn get_latest_matching<'a>(
        &'a self,
        _name: &'a PackageName,
        _req: &'a deps_core::VersionReq,
        _selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Option<Box<dyn deps_core::Version>>>> {
        Box::pin(async { Ok(None) })
    }

    fn search_raw<'a>(
        &'a self,
        _query: &'a str,
        _limit: usize,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn deps_core::Metadata>>>> {
        Box::pin(async { Ok(vec![]) })
    }
}

#[tokio::test]
async fn the_macro_arm_threads_freshness_through_a_dyn_registry() {
    let concrete = RecordingRegistry::default();
    let registry: &dyn Registry = &concrete;
    let name = PackageName::new("serde");
    let source = DependencySource::Registry;
    let enabled = FreshnessSettings::default();

    for freshness in [FreshnessSettings::Disabled, enabled] {
        let versions = registry
            .fetch_versions(VersionQuery {
                name: &name,
                source: &source,
                freshness,
                demand: PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .expect("versions");
        assert_eq!(versions.len(), 1);
    }

    assert_eq!(concrete.disabled_fetches.load(Ordering::Relaxed), 1);
    assert_eq!(concrete.enabled_fetches.load(Ordering::Relaxed), 1);
}
