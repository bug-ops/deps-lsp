//! A registry that does not override `fetch_versions` does not claim to honor the publish-time
//! demand, and its `fetch_versions` forwards to the base `get_versions` unchanged.

#![cfg(feature = "test-util")]

use deps_core::test_util::{MockRegistry, MockVersion};
use deps_core::{
    DependencySource, FreshnessSettings, PackageName, PublishTimeDemand, Registry, VersionQuery,
};

#[test]
fn the_default_registry_does_not_honor_publish_time_demand() {
    assert!(!MockRegistry::new().honors_publish_time_demand());
}

fn strings(list: &[Box<dyn deps_core::Version>]) -> Vec<String> {
    list.iter()
        .map(|v| v.version_string().to_string())
        .collect()
}

#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "pins the default `fetch_versions` against the base method it forwards to"
)]
async fn the_default_fetch_equals_the_base_fetch_for_every_demand() {
    let registry = MockRegistry::new().with_versions(vec![MockVersion::new("1.0.0")]);
    let name = PackageName::new("serde");
    let source = DependencySource::Registry;
    let base = Registry::get_versions(&registry, &name)
        .await
        .expect("versions");
    for demand in [
        PublishTimeDemand::NotRequired,
        PublishTimeDemand::NativeWindow,
    ] {
        let fetched = registry
            .fetch_versions(VersionQuery {
                name: &name,
                source: &source,
                freshness: FreshnessSettings::Disabled,
                demand,
                deadline: None,
            })
            .await
            .expect("versions");
        assert_eq!(strings(&fetched), strings(&base), "{demand:?}");
    }
}
