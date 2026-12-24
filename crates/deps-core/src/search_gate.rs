//! The gate a typed package name passes before a public registry search sees it.
//!
//! A search sends what the user typed to a public host, so [`dyn Registry::search`](crate::Registry)
//! takes a [`PublicQuery`], which only [`SearchGate::admit`] creates. The driving adapter builds
//! the gate for the manifest being edited.

use std::sync::Arc;

/// Judges whether text typed as a package name may be sent to a public registry.
///
/// An implementor is built for one manifest. It must answer `false` whenever the settings that
/// apply to that manifest send the name elsewhere, or whenever it cannot tell.
pub trait SearchRouting: Send + Sync {
    /// Whether `query` may reach a public host. Blocking: it may read files.
    fn is_public(&self, query: &str) -> bool;
}

/// Decides which typed package names a public search gets to see.
///
/// # Examples
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// use std::sync::Arc;
///
/// use deps_core::search_gate::{SearchGate, SearchRouting};
///
/// struct Mirror;
///
/// impl SearchRouting for Mirror {
///     fn is_public(&self, _query: &str) -> bool {
///         false
///     }
/// }
///
/// let admitted = SearchGate::unrestricted().admit("serde").await;
/// assert_eq!(admitted.as_ref().map(|query| query.as_str()), Some("serde"));
/// assert!(SearchGate::routed(Arc::new(Mirror)).admit("serde").await.is_none());
/// # }
/// ```
#[derive(Clone)]
pub struct SearchGate(Gate);

#[derive(Clone)]
enum Gate {
    Unrestricted,
    Closed,
    Routed(Arc<dyn SearchRouting>),
}

impl SearchGate {
    /// A gate that admits everything, for a caller with no routing to apply: tests and tools
    /// that search a public registry by design.
    #[must_use]
    pub const fn unrestricted() -> Self {
        Self(Gate::Unrestricted)
    }

    /// A gate that admits nothing, for a manifest whose routing cannot be judged.
    #[must_use]
    pub const fn closed() -> Self {
        Self(Gate::Closed)
    }

    /// A gate that asks `routing` about every query.
    #[must_use]
    pub fn routed(routing: Arc<dyn SearchRouting>) -> Self {
        Self(Gate::Routed(routing))
    }

    /// `query` as a [`PublicQuery`], or `None` when it must not reach a public host.
    pub async fn admit(&self, query: &str) -> Option<PublicQuery> {
        let admitted = PublicQuery(query.to_owned());
        match &self.0 {
            Gate::Unrestricted => Some(admitted),
            Gate::Closed => None,
            Gate::Routed(routing) => {
                let routing = Arc::clone(routing);
                tokio::task::spawn_blocking(move || {
                    routing.is_public(&admitted.0).then_some(admitted)
                })
                .await
                .ok()
                .flatten()
            }
        }
    }
}

impl std::fmt::Debug for SearchGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self.0 {
            Gate::Unrestricted => "unrestricted",
            Gate::Closed => "closed",
            Gate::Routed(_) => "routed",
        };
        f.debug_tuple("SearchGate").field(&kind).finish()
    }
}

/// Typed text that a [`SearchGate`] has allowed to reach a public search.
///
/// `Debug` does not print the text, which may be a partly typed credential.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicQuery(String);

impl PublicQuery {
    /// The admitted text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for PublicQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PublicQuery(..)")
    }
}
