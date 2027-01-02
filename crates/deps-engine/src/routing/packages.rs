//! Bundler, Dart, Composer and `NuGet`: mirrors and repositories that replace or precede the
//! public registry.

use std::path::{Path, PathBuf};

use deps_core::config_trust::{OperatorEnvName, OperatorEnvVar};
use deps_core::fs_probe::config_ancestors;
use deps_core::operator_routing::{
    IndexFile, IndexVariable, OperatorIndex, OperatorRoute, OperatorSetting,
};
use serde_json::Value;

#[cfg(feature = "nuget")]
use super::msbuild;
use super::{
    ConfigFile, ConfigSource, Evidence, Finding, Project, RoutingOracle, agreed, check_files,
    finding, is_public_url, read_config, route_of, unknown_if, variable, verdict,
};

const RUBYGEMS: [&str; 2] = ["https://rubygems.org", "https://www.rubygems.org"];
const PUB_DEV: [&str; 2] = ["https://pub.dev", "https://pub.dartlang.org"];
const PACKAGIST: [&str; 2] = ["https://repo.packagist.org", "https://packagist.org"];

const MIRROR_PREFIX: &str = "BUNDLE_MIRROR__";

pub(super) fn bundler(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    Evidence::first(
        std::iter::once_with(|| verdict(bundler_operator(oracle, Some(&project.dir))))
            .chain(std::iter::once_with(|| bundler_project(oracle, project))),
    )
}

/// The `Gemfile`s Bundler reads for `project`.
pub(super) fn bundler_project(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    // Another Gemfile is read only when no manifest was named.
    let elsewhere = || {
        if project.manifest_named {
            Evidence::Default
        } else {
            other_gemfile(oracle, &project.dir)
        }
    };
    let gemfiles = project.manifests.iter().map(|m| gemfile(&m.content));
    Evidence::first(std::iter::once_with(elsewhere).chain(gemfiles))
}

/// Where Bundler's settings send gems: to the mirror that stands in for rubygems.org, else
/// away from the public registry.
pub(super) fn bundler_route(oracle: &RoutingOracle, dir: Option<&Path>) -> OperatorRoute {
    route_of(bundler_operator(oracle, dir), || {
        bundler_mirror(oracle, dir)
    })
}

/// The one mirror every Bundler setting names for rubygems.org. A mirror of anything else, a
/// `FALLBACK_TIMEOUT`, which lets rubygems.org be asked too, or anything unreadable, unusable
/// or in disagreement answers `None`.
fn bundler_mirror(oracle: &RoutingOracle, dir: Option<&Path>) -> Option<OperatorIndex> {
    let mut declared = Vec::new();
    for name in OperatorEnvName::discovered(oracle.env.as_ref(), MIRROR_PREFIX, "") {
        let Some(value) = oracle.var(name.as_str()).ok()? else {
            continue;
        };
        let key = name.as_str().strip_prefix(MIRROR_PREFIX)?;
        if mirrors_rubygems(key, &value)? {
            declared.push(OperatorIndex::from_bundle_mirror(
                oracle.env.as_ref(),
                &name,
            )?);
        }
    }
    for source in bundle_sources(oracle, dir).ok()? {
        let content = match read_config(source.path()) {
            ConfigFile::Missing => continue,
            ConfigFile::Unreadable => return None,
            ConfigFile::Text(content) => content,
        };
        for (key, value) in mirror_lines(&content) {
            let value = value?;
            if mirrors_rubygems(key, value)? {
                declared.push(source.index(IndexFile::BundleConfig, value)?);
            }
        }
    }
    agreed(declared)
}

/// Whether the mirror setting of `key`, the part after `BUNDLE_MIRROR__`, puts `value` in the
/// place of rubygems.org. `None` for a setting about anything else.
fn mirrors_rubygems(key: &str, value: &str) -> Option<bool> {
    if is_public_url(value, &RUBYGEMS) {
        return Some(false);
    }
    let key = key.trim_end_matches('/').to_ascii_uppercase();
    matches!(key.as_str(), "ALL" | "HTTPS://RUBYGEMS__ORG").then_some(true)
}

/// The operator's mirrors, in the environment and in `.bundle/config` files.
pub(super) fn bundler_operator(oracle: &RoutingOracle, dir: Option<&Path>) -> Finding {
    let mirrors = oracle
        .var_names(MIRROR_PREFIX)
        .into_iter()
        .find_map(|name| {
            let evidence = oracle.var(&name).map_or_else(
                |unknown| unknown,
                |mirror| {
                    Evidence::rerouted_if(
                        mirror.is_some_and(|mirror| !is_public_url(&mirror, &RUBYGEMS)),
                    )
                },
            );
            finding(OperatorSetting::BundleMirrorVariable, evidence)
        });
    mirrors.or_else(|| {
        let evidence = bundle_sources(oracle, dir).map_or_else(
            |unknown| unknown,
            |sources| check_files(paths(&sources), bundle_config),
        );
        finding(OperatorSetting::BundleConfig, evidence)
    })
}

/// The Gemfile `BUNDLE_GEMFILE` names, as a variable or in a `.bundle/config`.
fn other_gemfile(oracle: &RoutingOracle, dir: &Path) -> Evidence {
    let configured = |content: &str| {
        unknown_if(
            content
                .lines()
                .any(|line| line.trim().starts_with("BUNDLE_GEMFILE:")),
        )
    };
    Evidence::first(
        std::iter::once_with(|| named_manifest(oracle, "BUNDLE_GEMFILE", gemfile)).chain(
            std::iter::once_with(|| {
                bundle_sources(oracle, Some(dir)).map_or_else(
                    |unknown| unknown,
                    |sources| check_files(paths(&sources), configured),
                )
            }),
        ),
    )
}

/// The configuration files Bundler may read. Only the user's own can name a mirror to use.
fn bundle_sources(
    oracle: &RoutingOracle,
    dir: Option<&Path>,
) -> Result<Vec<ConfigSource>, Evidence> {
    let user = oracle
        .home
        .as_ref()
        .map(|home| home.join(".bundle").join("config"));
    let mut project: Vec<PathBuf> = dir
        .into_iter()
        .flat_map(config_ancestors)
        .map(|dir| dir.join(".bundle").join("config"))
        .filter(|path| user.as_ref().is_none_or(|user| user.as_path() != path))
        .collect();
    // Bundler expands a `~`, and reads a relative path from the project.
    if let Some(app) = oracle.var("BUNDLE_APP_CONFIG")? {
        let app = match app.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => oracle
                .home()
                .map(|home| home.join(rest.trim_start_matches(['/', '\\']))),
            // Another user's home.
            Some(_) => None,
            None if Path::new(&app).is_absolute() => Some(PathBuf::from(app)),
            None => dir.map(|dir| dir.join(app)),
        };
        project.push(app.ok_or(Evidence::Unknown)?.join("config"));
    }
    let mut sources: Vec<ConfigSource> = project.into_iter().map(ConfigSource::Other).collect();
    sources.extend(
        oracle
            .env_path(OperatorEnvVar::BundleUserHome)?
            .map(|home| oracle.named_by_variable(home.join("config"), dir)),
    );
    sources.extend(
        oracle
            .env_path(OperatorEnvVar::BundleUserConfig)?
            .map(|file| oracle.named_by_variable(file, dir)),
    );
    sources.extend(user.map(ConfigSource::standard));
    Ok(sources)
}

/// The manifest variable `name` points a tool at, instead of the usual one.
fn named_manifest(oracle: &RoutingOracle, name: &str, check: fn(&str) -> Evidence) -> Evidence {
    match oracle.var_path(name) {
        Ok(None) => Evidence::Default,
        Ok(Some(path)) => match read_config(&path) {
            ConfigFile::Text(content) => check(&content),
            ConfigFile::Missing | ConfigFile::Unreadable => Evidence::Unknown,
        },
        Err(unknown) => unknown,
    }
}

/// The mirror settings of a `.bundle/config`, YAML lines such as
/// `BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: "url"`: each a key after `BUNDLE_MIRROR__` with
/// its value, `None` when the line holds none.
fn mirror_lines(content: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    const QUOTES: [char; 2] = ['"', '\''];
    content.lines().filter_map(|line| {
        let setting = line
            .trim()
            .trim_start_matches(QUOTES)
            .strip_prefix(MIRROR_PREFIX)?;
        Some(match setting.rsplit_once(": ") {
            Some((key, value)) => (
                key.trim_end_matches(QUOTES),
                Some(value.trim_matches(QUOTES)),
            ),
            None => (setting, None),
        })
    })
}

fn bundle_config(content: &str) -> Evidence {
    Evidence::rerouted_if(
        mirror_lines(content)
            .any(|(_, mirror)| !mirror.is_some_and(|mirror| is_public_url(mirror, &RUBYGEMS))),
    )
}

/// A `source` of the whole Gemfile. The gems of a `source ... do` block are the parser's.
fn gemfile(content: &str) -> Evidence {
    Evidence::first(
        content
            .lines()
            .flat_map(|line| line.split('#').next().unwrap_or_default().split(';'))
            .map(statement),
    )
}

fn statement(statement: &str) -> Evidence {
    let statement = statement.trim();
    let call = |name: &str| {
        statement
            .strip_prefix(name)
            .filter(|rest| rest.starts_with([' ', '\t', '(']))
    };
    // Code of another file, or built at run time, can name any source.
    if ["eval_gemfile", "instance_eval", "eval"]
        .iter()
        .any(|name| call(name).is_some())
    {
        return Evidence::Unknown;
    }
    let Some(rest) = call("source") else {
        return Evidence::Default;
    };
    if statement.ends_with(" do") || statement.ends_with('{') {
        return Evidence::Default;
    }
    let rest = rest.trim_start_matches([' ', '\t', '(']);
    if rest.starts_with(":rubygems") {
        return Evidence::Default;
    }
    match rest.split(['"', '\'']).nth(1) {
        Some(url) => Evidence::rerouted_if(!is_public_url(url, &RUBYGEMS)),
        None => Evidence::Unknown,
    }
}

/// Where `PUB_HOSTED_URL`, the only setting that moves pub.dev, sends packages.
pub(super) fn dart_route(oracle: &RoutingOracle) -> OperatorRoute {
    route_of(finding(variable("PUB_HOSTED_URL"), dart(oracle)), || {
        OperatorIndex::from_env(oracle.env.as_ref(), IndexVariable::PubHostedUrl)
    })
}

pub(super) fn dart(oracle: &RoutingOracle) -> Evidence {
    match oracle.var("PUB_HOSTED_URL") {
        Ok(url) => Evidence::rerouted_if(url.is_some_and(|url| !is_public_url(&url, &PUB_DEV))),
        Err(unknown) => unknown,
    }
}

pub(super) fn composer(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    Evidence::first(
        std::iter::once_with(|| composer_project(project)).chain(std::iter::once_with(|| {
            verdict(composer_operator(oracle, Some(&project.dir)))
        })),
    )
}

/// The `repositories` of the project's manifests.
pub(super) fn composer_project(project: &Project<'_>) -> Evidence {
    Evidence::first(project.manifests.iter().map(|m| repositories(&m.content)))
}

/// Where Composer's settings send packages: to the repository that does nothing but replace
/// Packagist, else away from the public registry.
pub(super) fn composer_route(oracle: &RoutingOracle, dir: Option<&Path>) -> OperatorRoute {
    route_of(composer_operator(oracle, dir), || {
        composer_repository(oracle, dir)
    })
}

/// The manifest `COMPOSER` names, and the operator's global `config.json`.
pub(super) fn composer_operator(oracle: &RoutingOracle, dir: Option<&Path>) -> Finding {
    let named = named_manifest(oracle, "COMPOSER", repositories);
    finding(variable("COMPOSER"), named).or_else(|| {
        let evidence = composer_configs(oracle, dir).map_or_else(
            |unknown| unknown,
            |sources| check_files(paths(&sources), repositories),
        );
        finding(OperatorSetting::ComposerConfig, evidence)
    })
}

/// The repository every `config.json` that moves Packagist names in its place. Anything
/// unreadable, unusable or in disagreement answers `None`.
fn composer_repository(oracle: &RoutingOracle, dir: Option<&Path>) -> Option<OperatorIndex> {
    if named_manifest(oracle, "COMPOSER", repositories) != Evidence::Default {
        return None;
    }
    let mut declared = Vec::new();
    for source in composer_configs(oracle, dir).ok()? {
        let content = match read_config(source.path()) {
            ConfigFile::Missing => continue,
            ConfigFile::Unreadable => return None,
            ConfigFile::Text(content) => content,
        };
        if let Packagist::Replaced(url) = packagist_replacement(&content)? {
            declared.push(source.index(IndexFile::ComposerConfig, &url)?);
        }
    }
    agreed(declared)
}

/// `config.json` of the one directory Composer takes as its global home: `COMPOSER_HOME`,
/// else the first existing of its defaults, the XDG one only on a system that uses XDG.
fn composer_configs(
    oracle: &RoutingOracle,
    dir: Option<&Path>,
) -> Result<Vec<ConfigSource>, Evidence> {
    if let Some(home) = oracle.env_path(OperatorEnvVar::ComposerHome)? {
        return Ok(vec![
            oracle.named_by_variable(home.join("config.json"), dir),
        ]);
    }
    let uses_xdg = !oracle.var_names("XDG_").is_empty() || oracle.system("etc/xdg").is_dir();
    let xdg = if uses_xdg {
        oracle.user_config(dir, "composer", "config.json")?
    } else {
        None
    };
    let dot = oracle
        .home
        .as_ref()
        .map(|home| ConfigSource::standard(home.join(".composer").join("config.json")));
    let app_data = oracle
        .env_path(OperatorEnvVar::AppData)?
        .map(|data| oracle.under_variable(data.join("Composer").join("config.json"), dir));
    // Composer reads `%APPDATA%` on Windows and nowhere else, where it is normally unset.
    let candidates = if cfg!(windows) {
        [app_data, xdg, dot]
    } else {
        [xdg, dot, app_data]
    };
    Ok(candidates
        .into_iter()
        .flatten()
        .find(|source| source.path().parent().is_some_and(Path::is_dir))
        .into_iter()
        .collect())
}

fn paths(sources: &[ConfigSource]) -> impl Iterator<Item = PathBuf> {
    sources.iter().map(|source| source.path().to_path_buf())
}

/// What a `config.json` does to Packagist.
#[derive(Debug)]
enum Packagist {
    Untouched,
    Replaced(String),
}

const PACKAGIST_KEYS: [&str; 2] = ["packagist", "packagist.org"];

/// The one repository `repositories` of `content` puts in the place of Packagist, by
/// redefining its key or by turning it off and adding one. `None` for any other change.
fn packagist_replacement(content: &str) -> Option<Packagist> {
    // `{"packagist.org": false}`, the entry that turns a repository off.
    let switch = |entry: &Value| {
        let (key, value) = entry
            .as_object()
            .filter(|object| object.len() == 1)?
            .iter()
            .next()?;
        (PACKAGIST_KEYS.contains(&key.as_str()) && *value == Value::Bool(false)).then_some(())
    };
    let root = deps_core::parse_json_checked::<Value>(content.as_bytes()).ok()?;
    let entries: Vec<(Option<&str>, &Value)> = match root.get("repositories") {
        None | Some(Value::Null) => return Some(Packagist::Untouched),
        Some(Value::Array(entries)) => entries.iter().map(|entry| (None, entry)).collect(),
        Some(Value::Object(entries)) => entries
            .iter()
            .map(|(key, entry)| (Some(key.as_str()), entry))
            .collect(),
        Some(_) => return None,
    };
    let mut off = false;
    let mut redefined = Vec::new();
    let mut added = Vec::new();
    for (key, entry) in entries {
        let is_packagist = key.is_some_and(|key| PACKAGIST_KEYS.contains(&key));
        if switch(entry).is_some() || (is_packagist && *entry == Value::Bool(false)) {
            off = true;
        } else if is_packagist {
            redefined.push(entry);
        } else {
            added.push(entry);
        }
    }
    let url = |entry: &Value| {
        (entry.get("type").and_then(Value::as_str) == Some("composer"))
            .then(|| entry.get("url").and_then(Value::as_str))
            .flatten()
            .map(str::to_string)
    };
    let replacement = match (off, redefined.as_slice(), added.as_slice()) {
        (false, [entry], []) | (true, [], [entry]) => url(entry)?,
        (false, [], added) => {
            return added
                .iter()
                .all(|entry| url(entry).is_some_and(|url| is_public_url(&url, &PACKAGIST)))
                .then_some(Packagist::Untouched);
        }
        _ => return None,
    };
    Some(if is_public_url(&replacement, &PACKAGIST) {
        Packagist::Untouched
    } else {
        Packagist::Replaced(replacement)
    })
}

/// Whether `repositories` of a `composer.json` or `config.json` holds anything but Packagist,
/// a switch turning it off included.
fn repositories(content: &str) -> Evidence {
    let Ok(root) = deps_core::parse_json_checked::<Value>(content.as_bytes()) else {
        return Evidence::Unknown;
    };
    let entries: Vec<&Value> = match root.get("repositories") {
        None | Some(Value::Null) => return Evidence::Default,
        Some(Value::Array(entries)) => entries.iter().collect(),
        Some(Value::Object(entries)) => entries.values().collect(),
        Some(_) => return Evidence::Unknown,
    };
    let packagist = |entry: &Value| {
        entry.get("type").and_then(Value::as_str) == Some("composer")
            && entry
                .get("url")
                .and_then(Value::as_str)
                .is_some_and(|url| is_public_url(url, &PACKAGIST))
    };
    Evidence::rerouted_if(!entries.into_iter().all(packagist))
}

#[cfg(feature = "nuget")]
pub(super) fn nuget(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    let restored = msbuild::evidence(oracle, project);
    if restored != Evidence::Default {
        return restored;
    }
    let config = deps_nuget::config::resolve_for_routing(
        &project.dir,
        &oracle.nuget_cache,
        oracle.home.as_ref(),
        &oracle.env,
    );
    let name = deps_core::PackageName::new(project.name);
    if !config.asks_only_public(&name) {
        Evidence::Rerouted
    } else if config.is_undetermined() {
        Evidence::Unknown
    } else {
        Evidence::Default
    }
}

/// Without the `NuGet` configuration reader the routing cannot be determined.
#[cfg(not(feature = "nuget"))]
pub(super) fn nuget(_: &RoutingOracle, _: &Project<'_>) -> Evidence {
    Evidence::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gemfile_source_outside_a_block_replaces_rubygems() {
        for content in [
            "source 'https://gems.example'",
            "source(\"https://gems.example\")",
        ] {
            assert_eq!(gemfile(content), Evidence::Rerouted, "{content}");
        }
        for content in [
            "source 'https://rubygems.org'",
            "source :rubygems",
            "source 'https://gems.example' do\n  gem 'x'\nend",
            "# source 'https://gems.example'",
            "gem 'source'",
            "gem 'evaluate'",
        ] {
            assert_eq!(gemfile(content), Evidence::Default, "{content}");
        }
        assert_eq!(gemfile("source ENV_URL"), Evidence::Unknown);
    }

    #[test]
    fn only_packagist_repositories_leave_composer_public() {
        for content in [
            r#"{"repositories":[{"type":"composer","url":"https://r.example"}]}"#,
            r#"{"repositories":[{"type":"vcs","url":"https://r.example/x"}]}"#,
            r#"{"repositories":[{"packagist.org":false}]}"#,
            r#"{"repositories":{"packagist":false}}"#,
        ] {
            assert_eq!(repositories(content), Evidence::Rerouted, "{content}");
        }
        for content in [
            "{}",
            r#"{"repositories":[]}"#,
            r#"{"repositories":{"p":{"type":"composer","url":"https://repo.packagist.org"}}}"#,
        ] {
            assert_eq!(repositories(content), Evidence::Default, "{content}");
        }
        assert_eq!(repositories("{"), Evidence::Unknown);
    }
}
