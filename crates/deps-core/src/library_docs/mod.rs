//! Version-exact library documentation: the data one release publishes, how its untrusted text
//! is sanitised, and how it is cut into bounded parts (spec 110).
//!
//! Network access and ecosystem dispatch live in `deps-engine`; this module holds the types,
//! the URL builders and parsers of the structured sources, and the text pipeline, so every
//! adapter sanitises the same way.

mod link;
mod sanitize;
mod sections;
pub mod sources;

use std::time::SystemTime;

pub use link::PublisherLink;
pub use sanitize::RemovedContent;
pub(crate) use sanitize::sanitize;
pub use sections::{
    Links, MetadataField, Rendered, SectionEntry, SectionId, UnknownSection, render,
};

/// Largest README accepted from a source, in bytes.
pub const MAX_DOCUMENT_BYTES: usize = 4 * 1024 * 1024;

/// Documentation hosts no ecosystem registry fetches from by default.
///
/// The disk cache's host allow-list is pinned against these together with the registry bases.
pub const DOCUMENTATION_BASES: &[&str] = &["https://static.crates.io", "https://pkg.go.dev"];

/// The markup a README is written in.
///
/// # Examples
///
/// ```
/// use deps_core::library_docs::DocFormat;
///
/// assert_eq!(DocFormat::from_content_type("text/x-rst; charset=utf-8"), DocFormat::Rst);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocFormat {
    /// Markdown, possibly with raw HTML.
    Markdown,
    /// reStructuredText.
    Rst,
    /// Rendered HTML.
    Html,
    /// Plain text.
    Plain,
}

impl DocFormat {
    /// The format a `description_content_type` names; PyPI's default is reStructuredText.
    #[must_use]
    pub fn from_content_type(content_type: &str) -> Self {
        let essence = content_type.split(';').next().unwrap_or_default().trim();
        match essence.to_ascii_lowercase().as_str() {
            "text/markdown" => Self::Markdown,
            "text/plain" => Self::Plain,
            _ => Self::Rst,
        }
    }

    /// The format a README file name implies.
    #[must_use]
    pub fn from_file_name(name: &str) -> Self {
        let lower = name.to_ascii_lowercase();
        match lower.rsplit_once('.').map(|(_, extension)| extension) {
            Some("rst") => Self::Rst,
            Some("txt") => Self::Plain,
            Some("html" | "htm") => Self::Html,
            _ => Self::Markdown,
        }
    }

    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Rst => "rst",
            Self::Html => "html",
            Self::Plain => "plain",
        }
    }
}

/// How tightly a README is tied to the requested release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadmeScope {
    /// Published with exactly this release.
    Release,
    /// One text the registry keeps for the whole package.
    PackageLevel,
}

/// The README of a release, or why there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Readme {
    /// Unsanitised publisher text.
    Text {
        /// The raw text.
        raw: String,
        /// Its markup.
        format: DocFormat,
        /// How it relates to the release.
        scope: ReadmeScope,
    },
    /// The source supports READMEs but this release has none.
    NotPublished,
    /// The source only publishes metadata and links.
    LinksOnly,
    /// There is no documentation source for this ecosystem.
    Unsupported,
    /// The README exists but was not fetched, to keep within the request limit.
    OmittedForBudget,
}

/// Unverified, publisher-supplied link strings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawLinks {
    /// Documentation site.
    pub documentation: Option<String>,
    /// Source repository.
    pub repository: Option<String>,
    /// Project home page.
    pub homepage: Option<String>,
    /// Changelog.
    pub changelog: Option<String>,
}

/// Everything a source says about one release, before sanitisation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReleaseDocs {
    /// Publisher description.
    pub description: Option<String>,
    /// Publisher links.
    pub links: RawLinks,
    /// Deprecation message, when the release is deprecated.
    pub deprecation: Option<String>,
    /// Whether the release is yanked or retracted; `None` when the source does not say.
    pub yanked: Option<bool>,
    /// Whether the registry hides the release from its version lists while it stays
    /// installable; `None` when the source does not say.
    pub unlisted: Option<bool>,
    /// The README or why there is none.
    pub readme: Readme,
    /// The URL the README, or else the metadata, was read from.
    pub source_url: Option<String>,
    /// Oldest retrieval time among the inputs; `None` when nothing was read.
    pub retrieved_at: Option<SystemTime>,
    /// Fields whose source was not read: a parent document, or a request over the limit or
    /// that failed. An absent value says nothing about them.
    pub not_read: Vec<MetadataField>,
}

impl ReleaseDocs {
    /// An answer with no data, for a release without a documentation source.
    #[must_use]
    pub fn new(readme: Readme) -> Self {
        Self {
            description: None,
            links: RawLinks::default(),
            deprecation: None,
            yanked: None,
            unlisted: None,
            readme,
            source_url: None,
            retrieved_at: None,
            not_read: Vec::new(),
        }
    }
}
