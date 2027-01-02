//! The lookup of an operator's search across several indexes (#2667).
//!
//! The head client of a search is its first member, the further ones are its `fallback_chain`.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::str::FromStr;
use std::sync::Arc;

use deps_core::net_policy::RegistryAccessPolicy;
use deps_core::operator_routing::endpoint::CONFIGURED_INDEX;
use deps_core::operator_routing::{
    IndexReporter, IndexSearch, OperatorIndex, PublicIndex, SearchOrder,
};
use deps_core::registry::{CapResult, KeyShape, register_capped};
use deps_core::{ChainNotFound, DepsError, EcosystemId, FetchDeadline, Result};
use pep440_rs::Version;
use url::Url;

use super::{ParsedSimpleApi, PypiRegistry, PypiRegistryTier, request_name, simple_api_url};
use crate::types::PypiVersion;

/// The one host whose `403` uv reads as a package the index does not have.
const PYTORCH_HOST: &str = "download.pytorch.org";

impl PypiRegistry {
    /// Registers the indexes of `search` and returns the key a
    /// [`DependencySource::AlternateRegistry`](deps_core::parser::DependencySource) names them
    /// by. `reporter` makes the one that hears of the lookups of a member.
    ///
    /// `None` when `policy` refuses the URL of a member or the table of clients is full.
    #[must_use]
    pub fn register_operator_search(
        root: &Arc<Self>,
        search: &IndexSearch,
        policy: &RegistryAccessPolicy,
        reporter: impl Fn(&OperatorIndex) -> IndexReporter,
    ) -> Option<String> {
        let mut hops = Vec::new();
        for member in search.members() {
            let (url, endpoint) = Self::operator_access(member, policy, reporter(member))?;
            let endpoint = match search.order() {
                SearchOrder::FirstWithPackage => endpoint.requiring_settled_login(),
                SearchOrder::BestOfAll => endpoint,
            };
            hops.push(Self::operator_hop(root, &url, endpoint));
        }
        match search.public() {
            PublicIndex::Member => hops.push(root.public_hop()),
            PublicIndex::Absent => {}
        }
        let mut hops = hops.into_iter();
        let mut head = hops.next()?;
        head.fallback_chain = hops.map(Arc::new).collect();
        head.search = Some(search.order());

        let key = search.routing_key("pypi-search");
        let registered = register_capped(
            &root.alternates,
            key.clone(),
            EcosystemId::Pypi,
            KeyShape::Opaque,
            || Arc::new(head),
        );
        matches!(registered, CapResult::Inserted | CapResult::AlreadyPresent).then_some(key)
    }

    /// The versions of `name` on the members of this search, asked in `order`.
    pub(super) async fn search_catalog(
        &self,
        order: SearchOrder,
        name: &str,
        deadline: Option<FetchDeadline>,
    ) -> Result<ParsedSimpleApi> {
        let normalized = request_name(name, CONFIGURED_INDEX)?;
        let lookups: Vec<_> = std::iter::once(self)
            .chain(self.fallback_chain.iter().map(Arc::as_ref))
            .map(|member| Box::pin(member.member_catalog(order, name, &normalized, deadline)))
            .collect();
        let found = order
            .ask(lookups)
            .await
            .map_err(DepsError::into_chain_halt)?;
        let listed = !found.is_empty();
        let catalog = merged(found);
        if catalog.versions.is_empty() && catalog.quarantine.is_none() {
            if let PypiRegistryTier::OperatorDeclared(endpoint) = &self.tier {
                endpoint.report_no_data();
            }
            if !listed {
                let mut missing = ChainNotFound::new();
                missing.record_answered_empty();
                return Err(missing.error(name, CONFIGURED_INDEX));
            }
        }
        Ok(catalog)
    }

    /// The page of `name` on this member, `None` when the member does not have the package.
    async fn member_catalog(
        &self,
        order: SearchOrder,
        name: &str,
        normalized: &str,
        deadline: Option<FetchDeadline>,
    ) -> Result<Option<ParsedSimpleApi>> {
        let url = simple_api_url(&self.simple_base, normalized);
        let lookup = Box::pin(async {
            match self.fetch_page(&url).await {
                Ok(data) => self.parse_page(name, data.as_ref()).map(Some),
                Err(error) if self.lacks_package(order, &error) => Ok(None),
                Err(error) => Err(error),
            }
        });
        match &self.tier {
            PypiRegistryTier::OperatorDeclared(endpoint) => {
                // A member's answer is judged with the others', so only its failure is its own.
                endpoint.observe(deadline, |_| true, lookup).await
            }
            PypiRegistryTier::Public | PypiRegistryTier::WorkspaceDeclared => lookup.await,
        }
    }

    /// Whether `error` says this member does not have the package, as the tool searching in
    /// `order` reads it. pip also reads an object store's `AccessDenied` that way (#2380); uv
    /// only a `404`, so that a refusal never sends the name to the next index.
    fn lacks_package(&self, order: SearchOrder, error: &DepsError) -> bool {
        match (order, error.http_status()) {
            (_, Some(404)) => true,
            (SearchOrder::FirstWithPackage, Some(403)) => {
                Url::parse(&self.simple_base).is_ok_and(|url| url.host_str() == Some(PYTORCH_HOST))
            }
            (SearchOrder::BestOfAll, _) => {
                matches!(error, DepsError::ObjectStoreAccessDenied { .. })
            }
            (SearchOrder::FirstWithPackage, _) => false,
        }
    }
}

/// The versions of several indexes taken together, newest first. One listed by several counts as
/// yanked only when every index yanks it, and carries a project status any of them reports.
fn merged(catalogs: Vec<ParsedSimpleApi>) -> ParsedSimpleApi {
    let mut versions: BTreeMap<Version, PypiVersion> = BTreeMap::new();
    let mut quarantine = None;
    let mut deprecation = None;
    for catalog in catalogs {
        quarantine = quarantine.or(catalog.quarantine);
        deprecation = deprecation.or(catalog.deprecation);
        for version in catalog.versions {
            let Ok(parsed) = Version::from_str(version.version.as_str()) else {
                continue;
            };
            match versions.entry(parsed) {
                Entry::Vacant(entry) => {
                    entry.insert(version);
                }
                Entry::Occupied(mut entry) => {
                    let held = entry.get_mut();
                    held.yanked &= version.yanked;
                    held.quarantine = held.quarantine.take().or(version.quarantine);
                    held.deprecation = held.deprecation.take().or(version.deprecation);
                    // A release cooldown counts from the youngest copy.
                    held.published_at = held.published_at.max(version.published_at);
                }
            }
        }
    }
    ParsedSimpleApi {
        versions: versions.into_values().rev().collect(),
        quarantine,
        deprecation,
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn catalog(versions: &[(&str, bool)]) -> ParsedSimpleApi {
        ParsedSimpleApi {
            versions: versions
                .iter()
                .map(|(version, yanked)| {
                    let mut listed = PypiVersion::available((*version).into());
                    listed.yanked = *yanked;
                    listed
                })
                .collect(),
            quarantine: None,
            deprecation: None,
        }
    }

    #[tokio::test]
    async fn a_name_nothing_is_left_of_asks_no_member() {
        let mut server = mockito::Server::new_async().await;
        let asked = server
            .mock("GET", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let member = PypiRegistry::with_public_base_for_test(
            Arc::new(deps_core::HttpCache::new()),
            format!("{}/simple", server.url()),
        );

        let found = member
            .search_catalog(SearchOrder::BestOfAll, "..", None)
            .await;

        assert_matches!(found.err(), Some(DepsError::PackageNotFound { .. }));
        asked.assert_async().await;
    }

    #[test]
    fn a_status_of_one_index_stays_with_the_version() {
        let mut quarantined = catalog(&[("1.0", false)]);
        quarantined.versions[0].quarantine = Some(Arc::new(deps_core::Quarantine { reason: None }));

        let found = merged(vec![catalog(&[("1.0", false)]), quarantined]);

        assert!(found.versions[0].quarantine.is_some());
    }

    #[test]
    fn equal_versions_are_one_and_yanked_only_when_all_are() {
        let found = merged(vec![
            catalog(&[("1.0", true), ("2.0", true)]),
            catalog(&[("1.0.0", false), ("2.0", true), ("10.0", false)]),
        ]);

        let listed: Vec<_> = found
            .versions
            .iter()
            .map(|version| (version.version.as_str(), version.yanked))
            .collect();

        assert_eq!(listed, [("10.0", false), ("2.0", true), ("1.0", false)]);
    }
}
