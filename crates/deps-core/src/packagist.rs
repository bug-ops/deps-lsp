//! Packagist's minified `p2` metadata, shared by the Composer registry client and the Composer
//! documentation source so the format rules exist once.
//!
//! The first entry of a version list is complete. Every later entry carries only the keys that
//! changed, and the string `"__unset"` removes a key, as `null` does. A value of a shape this
//! module does not read also removes the key, since the previous release's value no longer
//! holds; `license` alone keeps it then.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

const UNSET: &str = "__unset";

/// Packagist's `abandoned` mark on a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Abandonment {
    /// `true`: abandoned, with no successor named.
    WithoutSuccessor,
    /// The replacement the publisher names, as written; it may be blank or prose.
    Replaced(String),
}

/// One entry of a minified version list: only what differs from the entry before it.
///
/// Keys that are not read (`require`, `autoload`, ...) are never built.
#[derive(Debug, Default, Deserialize)]
pub struct MinifiedEntry {
    #[serde(default)]
    version: Delta<String>,
    #[serde(default)]
    version_normalized: Delta<String>,
    #[serde(default)]
    time: Delta<String>,
    #[serde(default)]
    license: Delta<Licenses>,
    #[serde(default)]
    description: Delta<String>,
    #[serde(default)]
    homepage: Delta<String>,
    #[serde(default)]
    source: Delta<Source>,
    #[serde(default)]
    support: Delta<Support>,
    #[serde(default)]
    abandoned: Delta<Abandonment>,
}

/// One release with every inherited key filled in.
///
/// Walk a list by applying its entries in order to one value.
///
/// # Examples
///
/// ```
/// use deps_core::packagist::{ExpandedRelease, MinifiedEntry};
///
/// let entries: Vec<MinifiedEntry> = serde_json::from_str(
///     r#"[{"version":"2.0.0","license":["MIT"]},{"version":"1.0.0","license":"__unset"}]"#,
/// )
/// .unwrap();
///
/// let mut release = ExpandedRelease::default();
/// let licenses: Vec<_> = entries
///     .into_iter()
///     .map(|entry| {
///         release.apply(entry);
///         release.license.clone()
///     })
///     .collect();
///
/// assert_eq!(licenses, [vec!["MIT".to_string()], vec![]]);
/// ```
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ExpandedRelease {
    /// The tag name.
    pub version: Option<String>,
    /// Composer's normalized form of the tag.
    pub version_normalized: Option<String>,
    /// Publish time. The one key that is never inherited: an entry without it has no known date.
    pub time: Option<String>,
    /// SPDX identifiers.
    pub license: Vec<String>,
    /// Publisher description.
    pub description: Option<String>,
    /// Publisher home page.
    pub homepage: Option<String>,
    /// `source.url`.
    pub source_url: Option<String>,
    /// `support.docs`.
    pub support_docs: Option<String>,
    /// `support.source`.
    pub support_source: Option<String>,
    /// Whether the package is abandoned.
    pub abandoned: Option<Abandonment>,
}

impl ExpandedRelease {
    /// Advances to the release the next entry of the list describes.
    pub fn apply(&mut self, entry: MinifiedEntry) {
        entry.version.apply(&mut self.version);
        entry.version_normalized.apply(&mut self.version_normalized);
        self.time = entry.time.into_value();
        if let Delta::Changed(license) = entry.license {
            self.license = license.map(|license| license.0).unwrap_or_default();
        }
        entry.description.apply(&mut self.description);
        entry.homepage.apply(&mut self.homepage);
        if let Delta::Changed(source) = entry.source {
            self.source_url = source.and_then(|source| source.url);
        }
        if let Delta::Changed(support) = entry.support {
            let support = support.unwrap_or_default();
            self.support_docs = support.docs;
            self.support_source = support.source;
        }
        entry.abandoned.apply(&mut self.abandoned);
    }
}

/// What one entry says about one key.
#[derive(Debug, Default)]
enum Delta<T> {
    /// The key is absent: the previous release's value stands.
    #[default]
    Same,
    /// The key is present; `None` when it removes the value.
    Changed(Option<T>),
}

impl<T> Delta<T> {
    fn apply(self, slot: &mut Option<T>) {
        if let Self::Changed(value) = self {
            *slot = value;
        }
    }

    fn into_value(self) -> Option<T> {
        match self {
            Self::Same => None,
            Self::Changed(value) => value,
        }
    }
}

impl<'de, T: Shape> Deserialize<'de> for Delta<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ShapeVisitor(PhantomData))
    }
}

/// The JSON shapes a key accepts; every other shape is skipped unbuilt.
trait Shape: Sized {
    /// What a value of a shape this key does not read says about it.
    fn unreadable() -> Delta<Self> {
        Delta::Changed(None)
    }

    fn text(value: &str) -> Delta<Self>;

    fn flag(_: bool) -> Delta<Self> {
        Self::unreadable()
    }

    fn list<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<Delta<Self>, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Self::unreadable())
    }

    fn object<'de, A: MapAccess<'de>>(mut map: A) -> Result<Delta<Self>, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Self::unreadable())
    }
}

struct ShapeVisitor<T>(PhantomData<T>);

impl<'de, T: Shape> Visitor<'de> for ShapeVisitor<T> {
    type Value = Delta<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any value")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(if value == UNSET {
            Delta::Changed(None)
        } else {
            T::text(value)
        })
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(T::flag(value))
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(T::unreadable())
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(T::unreadable())
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(T::unreadable())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Delta::Changed(None))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        T::list(seq)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        T::object(map)
    }
}

impl Shape for String {
    fn text(value: &str) -> Delta<Self> {
        Delta::Changed(Some(value.to_string()))
    }
}

impl Shape for Abandonment {
    fn text(value: &str) -> Delta<Self> {
        Delta::Changed(Some(Self::Replaced(value.to_string())))
    }

    fn flag(value: bool) -> Delta<Self> {
        Delta::Changed(value.then_some(Self::WithoutSuccessor))
    }
}

/// `license`: one identifier or a list of them.
#[derive(Debug)]
struct Licenses(Vec<String>);

impl Shape for Licenses {
    /// A garbled `license` is not a statement that the release has none.
    fn unreadable() -> Delta<Self> {
        Delta::Same
    }

    fn text(value: &str) -> Delta<Self> {
        Delta::Changed(Some(Self(vec![value.to_string()])))
    }

    /// Keeps the string entries; a non-empty list without one is unreadable.
    fn list<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<Delta<Self>, A::Error> {
        let mut licenses = Vec::new();
        let mut listed = false;
        while let Some(entry) = seq.next_element::<Delta<String>>()? {
            listed = true;
            licenses.extend(entry.into_value());
        }
        Ok(if listed && licenses.is_empty() {
            Self::unreadable()
        } else {
            Delta::Changed(Some(Self(licenses)))
        })
    }
}

/// The part of `source` that is read.
#[derive(Debug)]
struct Source {
    url: Option<String>,
}

impl Shape for Source {
    fn text(_: &str) -> Delta<Self> {
        Self::unreadable()
    }

    fn object<'de, A: MapAccess<'de>>(mut map: A) -> Result<Delta<Self>, A::Error> {
        let mut url = None;
        while let Some(key) = map.next_key::<String>()? {
            if key == "url" {
                url = map.next_value::<Delta<String>>()?.into_value();
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(Delta::Changed(Some(Self { url })))
    }
}

/// The part of `support` that is read.
#[derive(Debug, Default)]
struct Support {
    docs: Option<String>,
    source: Option<String>,
}

impl Shape for Support {
    fn text(_: &str) -> Delta<Self> {
        Self::unreadable()
    }

    fn object<'de, A: MapAccess<'de>>(mut map: A) -> Result<Delta<Self>, A::Error> {
        let mut support = Self::default();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "docs" => support.docs = map.next_value::<Delta<String>>()?.into_value(),
                "source" => support.source = map.next_value::<Delta<String>>()?.into_value(),
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(Delta::Changed(Some(support)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expand(json: &str) -> Vec<ExpandedRelease> {
        let entries: Vec<MinifiedEntry> = serde_json::from_str(json).unwrap();
        let mut release = ExpandedRelease::default();
        entries
            .into_iter()
            .map(|entry| {
                release.apply(entry);
                release.clone()
            })
            .collect()
    }

    #[test]
    fn absent_keys_are_inherited_except_time() {
        let releases = expand(
            r#"[{"version":"2","version_normalized":"2.0","time":"t","license":"MIT",
                "description":"d","homepage":"h","source":{"url":"s"},
                "support":{"docs":"o","source":"p"},"abandoned":true},
               {"version":"1"}]"#,
        );

        let release = &releases[1];
        assert_eq!(release.version.as_deref(), Some("1"));
        assert_eq!(release.version_normalized.as_deref(), Some("2.0"));
        assert_eq!(release.time, None);
        assert_eq!(release.license, ["MIT"]);
        assert_eq!(release.description.as_deref(), Some("d"));
        assert_eq!(release.homepage.as_deref(), Some("h"));
        assert_eq!(release.source_url.as_deref(), Some("s"));
        assert_eq!(release.support_docs.as_deref(), Some("o"));
        assert_eq!(release.support_source.as_deref(), Some("p"));
        assert_eq!(release.abandoned, Some(Abandonment::WithoutSuccessor));
    }

    #[test]
    fn the_unset_marker_removes_every_key() {
        let releases = expand(
            r#"[{"version":"2","version_normalized":"2.0","time":"t","license":["MIT"],
                "description":"d","homepage":"h","source":{"url":"s"},
                "support":{"docs":"o","source":"p"},"abandoned":"a/b"},
               {"version":"1","version_normalized":"__unset","time":"__unset",
                "license":"__unset","description":"__unset","homepage":"__unset",
                "source":"__unset","support":"__unset","abandoned":"__unset"}]"#,
        );

        let release = &releases[1];
        assert_eq!(release.version.as_deref(), Some("1"));
        assert_eq!(release.version_normalized, None);
        assert_eq!(release.time, None);
        assert!(release.license.is_empty());
        assert_eq!(release.description, None);
        assert_eq!(release.homepage, None);
        assert_eq!(release.source_url, None);
        assert_eq!(release.support_docs, None);
        assert_eq!(release.support_source, None);
        assert_eq!(release.abandoned, None);
    }

    #[test]
    fn unreadable_shapes_remove_every_key_but_license() {
        let releases = expand(
            r#"[{"version":"2","license":"MIT","abandoned":"a/b","support":{"docs":"o"}},
               {"license":[7],"abandoned":{"x":[1]},"support":[],"description":{"a":1}},
               {"license":[]}]"#,
        );

        let release = &releases[1];
        assert_eq!(release.version.as_deref(), Some("2"));
        assert_eq!(release.license, ["MIT"]);
        assert_eq!(release.abandoned, None);
        assert_eq!(release.support_docs, None);
        assert_eq!(release.description, None);
        assert!(releases[2].license.is_empty());
    }
}
