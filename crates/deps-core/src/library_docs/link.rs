//! The only way a publisher-supplied URL reaches an answer.

/// Longest link kept, in bytes.
const MAX_LINK_BYTES: usize = 512;

/// An `https` URL without credentials, unverified and publisher-supplied.
///
/// # Examples
///
/// ```
/// use deps_core::library_docs::PublisherLink;
///
/// assert!(PublisherLink::parse("https://docs.rs/serde").is_some());
/// assert!(PublisherLink::parse("http://docs.rs/serde").is_none());
/// assert!(PublisherLink::parse("https://user:pw@example.com/").is_none());
/// assert!(PublisherLink::parse("javascript:alert(1)").is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublisherLink(String);

impl PublisherLink {
    /// `raw` normalised, or `None` when it is not an acceptable link.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        // A `git+https` repository URL names the same web location.
        let trimmed = trimmed.strip_prefix("git+").unwrap_or(trimmed);
        if trimmed.len() > MAX_LINK_BYTES {
            return None;
        }
        let url = url::Url::parse(trimmed).ok()?;
        let plain = url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none();
        (plain && url.as_str().len() <= MAX_LINK_BYTES).then(|| Self(url.into()))
    }

    /// The normalised URL.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
