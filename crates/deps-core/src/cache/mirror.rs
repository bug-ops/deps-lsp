//! Test seam that sends every request to one local mock server.

use super::HttpCache;
use std::borrow::Cow;
use url::Url;

/// A loopback server standing in for every registry origin.
///
/// A request for `https://<host>/<path>` is sent to `<mirror>/<host>/<path>`; cache keys,
/// scheme checks and response parsing keep seeing the real URL, so one mock server can serve
/// every ecosystem without a per-registry base override. Only a loopback address is accepted,
/// so a build that enables `test-util` by accident still cannot redirect traffic off the host.
#[derive(Debug, Clone)]
pub struct LoopbackMirror(Url);

impl LoopbackMirror {
    /// Returns `None` unless `base` is a plain `http` URL on a loopback host.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::cache::LoopbackMirror;
    ///
    /// assert!(LoopbackMirror::new("http://127.0.0.1:8080".parse().unwrap()).is_some());
    /// assert!(LoopbackMirror::new("http://example.com".parse().unwrap()).is_none());
    /// ```
    #[must_use]
    pub fn new(base: Url) -> Option<Self> {
        (base.scheme() == "http" && super::guard::is_loopback_host(base.as_str()))
            .then_some(Self(base))
    }

    fn rewrite(&self, url: &str) -> Option<String> {
        let (_, rest) = url.split_once("://")?;
        Some(format!("{}/{rest}", self.0.as_str().trim_end_matches('/')))
    }
}

impl HttpCache {
    /// Sends every later request to `mirror`; only the first call takes effect.
    pub fn mirror_requests_for_test(&self, mirror: LoopbackMirror) {
        self.mirror.get_or_init(|| mirror);
    }

    pub(super) fn mirrored<'a>(&self, url: &'a str) -> Cow<'a, str> {
        self.mirror
            .get()
            .and_then(|mirror| mirror.rewrite(url))
            .map_or(Cow::Borrowed(url), Cow::Owned)
    }
}
