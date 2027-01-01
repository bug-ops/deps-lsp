//! The origin-confined access to an operator's index, shared by every ecosystem that looks
//! packages up there (#2631, #2640, #2666).
//!
//! A login is sent to the index's origin only, no redirect leaves it, and no log or error
//! names more of the index's URL than that origin, its path being a possible secret.

use std::future::Future;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use dashmap::DashMap;
use url::Url;

use super::credentials::{self, IndexCredentials, UnreadableNetrc};
use super::{IndexReporter, OperatorIndex};
use crate::net_policy::TrustedPrefix;
use crate::redact::{RedactedUrl, with_hidden_url_paths};
use crate::registry::{CapResult, KeyShape, register_capped};
use crate::{DependencySource, DepsError, EcosystemId, FetchDeadline, HttpCache, Result};

/// The name errors give an index other than the public registry: it does not say where that
/// index is.
pub const CONFIGURED_INDEX: &str = "the configured package index";

/// How one operator index is asked, and who hears when it gives no data.
///
/// # Examples
///
/// ```
/// use deps_core::EcosystemId;
/// use deps_core::net_policy::MapEnv;
/// use deps_core::operator_routing::endpoint::OperatorEndpoint;
/// use deps_core::operator_routing::{IndexVariable, OperatorIndex, OperatorRoutes};
///
/// let env = MapEnv::new().with_var("PUB_HOSTED_URL", "https://pub.corp.example");
/// let index = OperatorIndex::from_env(&env, IndexVariable::PubHostedUrl).unwrap();
/// let reporter = OperatorRoutes::default().index_reporter(EcosystemId::Dart, &index);
///
/// assert!(OperatorEndpoint::new(&index, reporter).is_some());
/// ```
#[derive(Debug, Clone)]
pub struct OperatorEndpoint {
    origin: TrustedPrefix,
    credentials: Arc<IndexCredentials>,
    reporter: IndexReporter,
}

impl OperatorEndpoint {
    /// The access to `index`, reporting to `reporter`; `None` when its URL has no origin.
    #[must_use]
    pub fn new(index: &OperatorIndex, reporter: IndexReporter) -> Option<Self> {
        // ASSUMPTION: "origin-confined" lets a mirror redirect anywhere on its own origin.
        let origin = Url::parse(index.expose_url()).ok()?.join("/").ok()?;
        Some(Self {
            origin: TrustedPrefix::from_url(origin),
            credentials: Arc::new(IndexCredentials::new(index, reporter.access.clone())),
            reporter,
        })
    }

    /// This endpoint for an index whose miss sends the name on to the next one: it is not asked
    /// at all while it is unknown whether a login applies to it.
    #[must_use]
    pub fn requiring_settled_login(mut self) -> Self {
        Arc::make_mut(&mut self.credentials).unreadable_netrc = UnreadableNetrc::Refuse;
        self
    }

    /// Records that the index gave no data for a package, for a lookup whose [`Self::observe`]
    /// accepts any answer and judges them together.
    pub fn report_no_data(&self) {
        self.reporter.lookup(None).empty();
    }

    /// Fetches `url`, only from the index's origin, with the index's login when the
    /// [`OperatorRoutes`](super::OperatorRoutes) of the reporter reads logins.
    ///
    /// Call inside [`Self::observe`], which keeps the URL's path out of the logs and bounds the
    /// wait for a login.
    ///
    /// # Errors
    ///
    /// Returns an error when `url` leaves the index's origin, a login the index needs cannot be
    /// read, or the request fails.
    pub async fn get(
        &self,
        cache: &HttpCache,
        url: &str,
        accept: Option<&'static str>,
    ) -> Result<Bytes> {
        // An anonymous request is confined on redirects only, so the first URL is checked here.
        // It also keeps a login from being looked for on behalf of another origin.
        let target = Url::parse(url).ok();
        if !target.as_ref().is_some_and(|url| self.origin.permits(url)) {
            // Its path may repeat the index's secret one.
            let origin = target.map(|url| url.origin().ascii_serialization());
            return Err(DepsError::InvalidUri(RedactedUrl::new(
                origin.as_deref().unwrap_or_default(),
            )));
        }
        self.credentials
            .fetch(cache, url, &self.origin, accept)
            .await
    }

    /// Runs one lookup of a package, cut off at `deadline` by its caller: hides URL paths from
    /// its logs, and records a notice when it gives nothing `has_data` accepts.
    ///
    /// # Errors
    ///
    /// Returns the error of `lookup`.
    pub async fn observe<T>(
        &self,
        deadline: Option<FetchDeadline>,
        has_data: impl FnOnce(&T) -> bool,
        lookup: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let watch = self.reporter.lookup(deadline);
        let (found, refusal) = credentials::observed(deadline, with_hidden_url_paths(lookup)).await;
        match &found {
            Ok(found) if has_data(found) => watch.answered(),
            Ok(_) => watch.empty(),
            Err(error) => watch.failed_with(error, refusal),
        }
        found
    }
}

/// The clients of one ecosystem's registry for the indexes operators' settings name.
///
/// Clones share the clients.
#[derive(Debug)]
pub struct OperatorClients<C>(OnceLock<Arc<DashMap<String, Arc<C>>>>);

impl<C> Default for OperatorClients<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C> Clone for OperatorClients<C> {
    fn clone(&self) -> Self {
        Self(OnceLock::from(Arc::clone(self.map())))
    }
}

impl<C> OperatorClients<C> {
    /// A table that holds no client yet.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::operator_routing::endpoint::OperatorClients;
    ///
    /// const CLIENTS: OperatorClients<String> = OperatorClients::new();
    /// assert!(CLIENTS.get("key").is_none());
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self(OnceLock::new())
    }

    fn map(&self) -> &Arc<DashMap<String, Arc<C>>> {
        self.0.get_or_init(Arc::default)
    }

    /// Registers the client `make` builds from the index's URL and its access, and returns the
    /// key a [`DependencySource::AlternateRegistry`] names it by.
    ///
    /// `None` when the table is full; the caller then keeps the packages unresolved.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::EcosystemId;
    /// use deps_core::net_policy::MapEnv;
    /// use deps_core::operator_routing::endpoint::OperatorClients;
    /// use deps_core::operator_routing::{IndexVariable, OperatorIndex, OperatorRoutes};
    ///
    /// let env = MapEnv::new().with_var("PUB_HOSTED_URL", "https://pub.corp.example");
    /// let index = OperatorIndex::from_env(&env, IndexVariable::PubHostedUrl).unwrap();
    /// let reporter = OperatorRoutes::default().index_reporter(EcosystemId::Dart, &index);
    /// let clients = OperatorClients::<String>::default();
    ///
    /// let key = clients
    ///     .register(EcosystemId::Dart, &index, reporter, |url, _| url.to_owned())
    ///     .unwrap();
    ///
    /// assert_eq!(*clients.get(&key).unwrap(), "https://pub.corp.example");
    /// assert!(!key.contains("corp"));
    /// ```
    pub fn register(
        &self,
        ecosystem: EcosystemId,
        index: &OperatorIndex,
        reporter: IndexReporter,
        make: impl FnOnce(&str, OperatorEndpoint) -> C,
    ) -> Option<String> {
        let endpoint = OperatorEndpoint::new(index, reporter)?;
        let key = index.routing_key("operator-index");
        let registered =
            register_capped(self.map(), key.clone(), ecosystem, KeyShape::Opaque, || {
                Arc::new(make(index.expose_url(), endpoint))
            });
        matches!(registered, CapResult::Inserted | CapResult::AlreadyPresent).then_some(key)
    }

    /// The client registered under `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<Arc<C>> {
        self.map().get(key).map(|client| Arc::clone(&client))
    }

    /// The client that looks up `name` from `source`: `None` when the registry's own one does.
    ///
    /// # Errors
    ///
    /// [`DepsError::PackageNotFound`](crate::DepsError) for an index no client is registered
    /// for: asking the public registry instead would send it a name it must not see.
    pub fn client_for(&self, source: &DependencySource, name: &str) -> Result<Option<Arc<C>>> {
        let DependencySource::AlternateRegistry { index, .. } = source else {
            return Ok(None);
        };
        self.get(index)
            .map(Some)
            .ok_or_else(|| DepsError::not_found_locally(name, CONFIGURED_INDEX))
    }
}

/// Implements the lookups of [`Registry`](crate::Registry) that follow an operator's index.
///
/// Provides `fetch_versions`, `get_latest_matching_from` and `endpoint_for` for a client with an
/// `indexes: OperatorClients<Self>` field and a
/// `fn own_endpoint(&self, &PackageName) -> RegistryEndpoint`. The argument names the client
/// that answers the query and the query, and gives the future of its versions; without it that
/// is `client.versions_before(name, deadline)`.
#[macro_export]
macro_rules! impl_operator_index_methods {
    () => {
        $crate::impl_operator_index_methods!(
            |client, query| client.versions_before(query.name.as_str(), query.deadline)
        );
    };
    (|$client:ident, $query:ident| $versions:expr) => {
        fn fetch_versions<'a>(
            &'a self,
            $query: $crate::VersionQuery<'a>,
        ) -> $crate::ecosystem::BoxFuture<
            'a,
            $crate::error::Result<::std::vec::Vec<::std::boxed::Box<dyn $crate::Version>>>,
        > {
            ::std::boxed::Box::pin(async move {
                let index = self
                    .indexes
                    .client_for($query.source, $query.name.as_str())?;
                let $client = index.as_deref().unwrap_or(self);
                let versions = $versions.await?;
                Ok(versions
                    .into_iter()
                    .map(|v| ::std::boxed::Box::new(v) as ::std::boxed::Box<dyn $crate::Version>)
                    .collect())
            })
        }

        fn get_latest_matching_from<'a>(
            &'a self,
            name: &'a $crate::PackageName,
            source: &'a $crate::DependencySource,
            req: &'a $crate::VersionReq,
            selection_context: &'a $crate::SelectionContext,
        ) -> $crate::ecosystem::BoxFuture<
            'a,
            $crate::error::Result<::std::option::Option<::std::boxed::Box<dyn $crate::Version>>>,
        > {
            ::std::boxed::Box::pin(async move {
                let index = self.indexes.client_for(source, name.as_str())?;
                $crate::Registry::get_latest_matching(
                    index.as_deref().unwrap_or(self),
                    name,
                    req,
                    selection_context,
                )
                .await
            })
        }

        fn endpoint_for(
            &self,
            name: &$crate::PackageName,
            source: &$crate::DependencySource,
        ) -> $crate::RegistryEndpoint {
            match self.indexes.client_for(source, name.as_str()) {
                Ok(Some(index)) => index.own_endpoint(name),
                Ok(None) => self.own_endpoint(name),
                Err(_) => $crate::RegistryEndpoint::Unresolved,
            }
        }
    };
}
