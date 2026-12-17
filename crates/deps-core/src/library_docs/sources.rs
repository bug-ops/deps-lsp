//! Pure parsers of the registry documents the documentation arm reads.
//!
//! Each takes the raw body and returns a [`ReleaseDocs`] without URL or retrieval time, which
//! the caller adds.

use std::collections::HashMap;
use std::fmt;

use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use super::{DocFormat, RawLinks, Readme, ReadmeScope, ReleaseDocs};

/// Why a registry document could not be used.
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    /// The body is not the expected JSON.
    #[error("unreadable registry document")]
    Malformed(#[from] serde_json::Error),
    /// The document does not list the requested version.
    #[error("the registry does not list this version")]
    VersionNotListed,
}

type Result<T> = std::result::Result<T, SourceError>;

fn text(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.trim().is_empty())
}

fn published(raw: Option<String>, format: DocFormat, scope: ReadmeScope) -> Readme {
    match text(raw) {
        Some(raw) => Readme::Text { raw, format, scope },
        None => Readme::NotPublished,
    }
}

/// The record `crates.io/api/v1/crates/{name}/{version}` returns.
#[derive(Debug, Deserialize)]
pub struct CrateRecord {
    version: CrateVersion,
}

#[derive(Debug, Deserialize)]
struct CrateVersion {
    #[serde(rename = "crate")]
    krate: String,
    #[serde(default)]
    yanked: bool,
    description: Option<String>,
    repository: Option<String>,
    homepage: Option<String>,
    documentation: Option<String>,
}

impl CrateRecord {
    /// Parses the record.
    ///
    /// # Errors
    ///
    /// [`SourceError::Malformed`] when the body is not such a record.
    pub fn parse(body: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(body)?)
    }

    /// The registry's spelling of the crate name, which names the README file.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.version.krate
    }

    /// The release data, without a README.
    #[must_use]
    pub fn into_docs(self) -> ReleaseDocs {
        let version = self.version;
        ReleaseDocs {
            description: text(version.description),
            links: RawLinks {
                documentation: version.documentation,
                repository: version.repository,
                homepage: version.homepage,
                changelog: None,
            },
            yanked: Some(version.yanked),
            ..ReleaseDocs::new(Readme::NotPublished)
        }
    }
}

/// Parses `pypi.org/pypi/{name}/{version}/json`.
///
/// # Errors
///
/// [`SourceError::Malformed`] when the body is not such a document.
pub fn pypi(body: &[u8]) -> Result<ReleaseDocs> {
    #[derive(Deserialize)]
    struct Document {
        info: Info,
    }
    #[derive(Deserialize)]
    struct Info {
        summary: Option<String>,
        description: Option<String>,
        description_content_type: Option<String>,
        #[serde(default)]
        project_urls: Option<HashMap<String, Option<String>>>,
        home_page: Option<String>,
        #[serde(default)]
        yanked: bool,
    }
    let info = serde_json::from_slice::<Document>(body)?.info;
    let urls: HashMap<String, String> = info
        .project_urls
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(label, url)| {
            let key: String = label
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect::<String>()
                .to_ascii_lowercase();
            Some((key, url?))
        })
        .collect();
    let pick = |labels: &[&str]| labels.iter().find_map(|label| urls.get(*label).cloned());
    let format =
        DocFormat::from_content_type(info.description_content_type.as_deref().unwrap_or_default());
    Ok(ReleaseDocs {
        description: text(info.summary),
        links: RawLinks {
            documentation: pick(&["documentation", "docs"]),
            repository: pick(&["repository", "source", "sourcecode", "code", "github"]),
            homepage: pick(&["homepage", "home"]).or_else(|| text(info.home_page)),
            changelog: pick(&["changelog", "changes", "releasenotes", "history"]),
        },
        yanked: Some(info.yanked),
        ..ReleaseDocs::new(published(info.description, format, ReadmeScope::Release))
    })
}

/// Parses `pkg.go.dev/v1/module/{path}?version={version}&readme=true`.
///
/// # Errors
///
/// [`SourceError::Malformed`] when the body is not such a document.
pub fn go_module(body: &[u8]) -> Result<ReleaseDocs> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Module {
        repo_url: Option<String>,
        #[serde(default)]
        deprecated: bool,
        deprecation_comment: Option<String>,
        #[serde(default)]
        retracted: bool,
        readme: Option<File>,
    }
    #[derive(Deserialize)]
    struct File {
        filepath: Option<String>,
        contents: Option<String>,
    }
    let module: Module = serde_json::from_slice(body)?;
    let readme = module.readme.and_then(|file| {
        let format = DocFormat::from_file_name(file.filepath.as_deref().unwrap_or_default());
        Some((file.contents?, format))
    });
    let readme = match readme {
        Some((raw, format)) => published(Some(raw), format, ReadmeScope::Release),
        None => Readme::NotPublished,
    };
    Ok(ReleaseDocs {
        links: RawLinks {
            repository: module.repo_url,
            ..RawLinks::default()
        },
        deprecation: module
            .deprecated
            .then(|| text(module.deprecation_comment).unwrap_or_else(|| "deprecated".into())),
        yanked: Some(module.retracted),
        ..ReleaseDocs::new(readme)
    })
}

/// A `repository` value: a string or `{"url": …}`.
fn string(value: Option<Value>) -> Option<String> {
    match value? {
        Value::String(text) => Some(text),
        _ => None,
    }
}

/// Parses an npm packument, taking the metadata of `version` and the package README.
///
/// # Errors
///
/// [`SourceError::VersionNotListed`] when `version` is not in the packument, else
/// [`SourceError::Malformed`].
pub fn npm(body: &[u8], version: &str) -> Result<ReleaseDocs> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let packument = PackumentSeed { version }.deserialize(&mut deserializer)?;
    deserializer.end()?;
    let manifest = packument.manifest.ok_or(SourceError::VersionNotListed)?;
    let readme = packument
        .readme
        .0
        .filter(|readme| !readme.starts_with("ERROR: No README"));
    Ok(ReleaseDocs {
        description: text(manifest.description.0),
        links: RawLinks {
            repository: manifest.repository.0,
            homepage: manifest.homepage.0,
            ..RawLinks::default()
        },
        deprecation: text(manifest.deprecated.0),
        ..ReleaseDocs::new(published(
            readme,
            DocFormat::Markdown,
            ReadmeScope::PackageLevel,
        ))
    })
}

/// What [`npm`] keeps of a packument: nothing of any version but the wanted one is built.
struct Packument {
    readme: Text,
    manifest: Option<Manifest>,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    description: Text,
    #[serde(default)]
    homepage: Text,
    #[serde(default)]
    repository: Url,
    #[serde(default)]
    deprecated: Text,
}

/// A string, or nothing for a value of any other shape, which is skipped unbuilt.
#[derive(Default)]
struct Text(Option<String>);

/// A repository URL: a string, or the `url` of an object.
#[derive(Default)]
struct Url(Option<String>);

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer
            .deserialize_any(Lenient { url_key: false })
            .map(Self)
    }
}

impl<'de> Deserialize<'de> for Url {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer
            .deserialize_any(Lenient { url_key: true })
            .map(Self)
    }
}

struct Lenient {
    url_key: bool,
}

impl<'de> Visitor<'de> for Lenient {
    type Value = Option<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any value")
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E> {
        Ok(Some(value.to_string()))
    }

    fn visit_bool<E>(self, _: bool) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_i64<E>(self, _: i64) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E>(self, _: u64) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_f64<E>(self, _: f64) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut url = None;
        while let Some(key) = map.next_key::<String>()? {
            if self.url_key && key == "url" {
                url = map.next_value::<Text>()?.0;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(url)
    }
}

struct PackumentSeed<'a> {
    version: &'a str,
}

struct VersionsSeed<'a> {
    version: &'a str,
}

impl<'de> DeserializeSeed<'de> for PackumentSeed<'_> {
    type Value = Packument;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for PackumentSeed<'_> {
    type Value = Packument;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a packument")
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut packument = Packument {
            readme: Text::default(),
            manifest: None,
        };
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "readme" => packument.readme = map.next_value()?,
                "versions" => {
                    packument.manifest = map.next_value_seed(VersionsSeed {
                        version: self.version,
                    })?;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(packument)
    }
}

impl<'de> DeserializeSeed<'de> for VersionsSeed<'_> {
    type Value = Option<Manifest>;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for VersionsSeed<'_> {
    type Value = Option<Manifest>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the versions of a packument")
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut found = None;
        while let Some(key) = map.next_key::<String>()? {
            if key == self.version {
                found = Some(map.next_value()?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(found)
    }
}

/// The path of the README a JSR `{version}_meta.json` lists, without its leading `/`.
///
/// # Errors
///
/// [`SourceError::Malformed`] when the body is not such a document.
pub fn jsr_readme_path(body: &[u8]) -> Result<Option<String>> {
    #[derive(Deserialize)]
    struct Meta {
        #[serde(default)]
        manifest: HashMap<String, Value>,
    }
    let meta: Meta = serde_json::from_slice(body)?;
    Ok(meta
        .manifest
        .into_keys()
        .filter_map(|path| path.strip_prefix('/').map(str::to_string))
        .filter(|path| {
            !path.contains('/')
                && path.to_ascii_lowercase().starts_with("readme")
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
        .min())
}

/// Parses `pub.dev/api/packages/{name}` for one version's pubspec.
///
/// # Errors
///
/// As [`npm`].
pub fn dart(body: &[u8], version: &str) -> Result<ReleaseDocs> {
    #[derive(Deserialize)]
    struct Package {
        versions: Vec<Entry>,
    }
    #[derive(Deserialize)]
    struct Entry {
        version: String,
        #[serde(default)]
        retracted: bool,
        pubspec: Pubspec,
    }
    #[derive(Deserialize)]
    struct Pubspec {
        description: Option<String>,
        homepage: Option<String>,
        repository: Option<String>,
        documentation: Option<String>,
    }
    let package: Package = serde_json::from_slice(body)?;
    let entry = package
        .versions
        .into_iter()
        .find(|entry| entry.version == version)
        .ok_or(SourceError::VersionNotListed)?;
    Ok(ReleaseDocs {
        description: text(entry.pubspec.description),
        links: RawLinks {
            documentation: entry.pubspec.documentation,
            repository: entry.pubspec.repository,
            homepage: entry.pubspec.homepage,
            changelog: None,
        },
        yanked: Some(entry.retracted),
        ..ReleaseDocs::new(Readme::LinksOnly)
    })
}

/// Parses `rubygems.org/api/v2/rubygems/{name}/versions/{version}.json`.
///
/// # Errors
///
/// [`SourceError::Malformed`] when the body is not such a document.
pub fn rubygems(body: &[u8]) -> Result<ReleaseDocs> {
    #[derive(Deserialize)]
    struct Gem {
        info: Option<String>,
        source_code_uri: Option<String>,
        homepage_uri: Option<String>,
        documentation_uri: Option<String>,
        changelog_uri: Option<String>,
        yanked: Option<bool>,
    }
    let gem: Gem = serde_json::from_slice(body)?;
    Ok(ReleaseDocs {
        description: text(gem.info),
        links: RawLinks {
            documentation: gem.documentation_uri,
            repository: gem.source_code_uri,
            homepage: gem.homepage_uri,
            changelog: gem.changelog_uri,
        },
        yanked: gem.yanked,
        ..ReleaseDocs::new(Readme::LinksOnly)
    })
}

/// Parses Packagist's minified `p2/{vendor}/{package}.json` for one version.
///
/// Each entry carries only what differs from the one before it; `"__unset"` removes a key.
///
/// # Errors
///
/// As [`npm`].
pub fn composer(body: &[u8], name: &str, version: &str) -> Result<ReleaseDocs> {
    // Keys that are not read (`require`, `autoload`, ...) are never built.
    #[derive(Deserialize)]
    struct Document {
        packages: HashMap<String, Vec<Entry>>,
    }
    #[derive(Deserialize)]
    struct Entry {
        #[serde(default, deserialize_with = "present")]
        version: Option<Value>,
        #[serde(default, deserialize_with = "present")]
        description: Option<Value>,
        #[serde(default, deserialize_with = "present")]
        homepage: Option<Value>,
        #[serde(default, deserialize_with = "present")]
        source: Option<Value>,
        #[serde(default, deserialize_with = "present")]
        support: Option<Value>,
        #[serde(default, deserialize_with = "present")]
        abandoned: Option<Value>,
    }
    let mut document: Document = serde_json::from_slice(body)?;
    let entries = document
        .packages
        .remove(&name.to_ascii_lowercase())
        .ok_or(SourceError::VersionNotListed)?;
    let wanted = version.trim_start_matches('v');
    let mut current = serde_json::Map::new();
    for entry in entries {
        for (key, value) in [
            ("version", entry.version),
            ("description", entry.description),
            ("homepage", entry.homepage),
            ("source", entry.source),
            ("support", entry.support),
            ("abandoned", entry.abandoned),
        ] {
            match value {
                Some(value) if value.as_str() == Some("__unset") => {
                    current.remove(key);
                }
                Some(value) => {
                    current.insert(key.to_string(), value);
                }
                None => {}
            }
        }
        let found = current.get("version").and_then(Value::as_str);
        if found.is_some_and(|found| found.trim_start_matches('v') == wanted) {
            let support = current.get("support");
            let support = |key: &str| {
                support
                    .and_then(|support| support.get(key))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            };
            let source = current
                .get("source")
                .and_then(|source| source.get("url"))
                .and_then(Value::as_str)
                .map(|url| url.strip_suffix(".git").unwrap_or(url).to_string());
            return Ok(ReleaseDocs {
                description: text(string(current.get("description").cloned())),
                links: RawLinks {
                    documentation: support("docs"),
                    repository: source.or_else(|| support("source")),
                    homepage: string(current.get("homepage").cloned()),
                    changelog: None,
                },
                deprecation: match current.get("abandoned") {
                    Some(Value::String(replacement)) => {
                        Some(format!("abandoned; use {replacement}"))
                    }
                    Some(Value::Bool(true)) => Some("abandoned".into()),
                    _ => None,
                },
                ..ReleaseDocs::new(Readme::LinksOnly)
            });
        }
    }
    Err(SourceError::VersionNotListed)
}

/// A key that is there, even as `null`.
fn present<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn npm_reads_one_version_and_tolerates_other_shapes() {
        let body = br#"{"readme":{"not":"text"},"versions":{
            "1.0.0":{"description":["x"],"repository":{"type":"git","url":"https://r.example/"}},
            "2.0.0":{"description":"other"}}}"#;

        let docs = npm(body, "1.0.0").unwrap();

        assert_eq!(docs.description, None);
        assert_eq!(docs.links.repository.as_deref(), Some("https://r.example/"));
        assert_matches!(npm(body, "3.0.0"), Err(SourceError::VersionNotListed));
    }

    #[test]
    fn composer_expands_the_minified_entries() {
        let body = br#"{"packages":{"a/b":[
            {"version":"v2.0.0","description":"new","homepage":"https://h.example/"},
            {"version":"v1.0.0","description":"old","homepage":"__unset"}]}}"#;
        let docs = composer(body, "a/b", "1.0.0").unwrap();
        assert_eq!(docs.description.as_deref(), Some("old"));
        assert_eq!(docs.links.homepage, None);
        assert_matches!(
            composer(body, "a/b", "3.0.0"),
            Err(SourceError::VersionNotListed)
        );
    }

    #[test]
    fn npm_reports_the_package_readme_and_the_version_metadata() {
        let body = br##"{"readme":"# x","versions":{"1.0.0":{"repository":{"url":"git+https://github.com/a/b.git"}}}}"##;
        let docs = npm(body, "1.0.0").unwrap();
        assert_matches!(
            docs.readme,
            Readme::Text {
                scope: ReadmeScope::PackageLevel,
                ..
            }
        );
        assert!(docs.links.repository.is_some());
        assert_matches!(npm(body, "2.0.0"), Err(SourceError::VersionNotListed));
    }
}
