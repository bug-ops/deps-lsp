//! Bundler, Dart, Composer and `NuGet`: mirrors and repositories that replace or precede the
//! public registry.

use std::path::{Path, PathBuf};

use deps_core::fs_probe::config_ancestors;
use serde_json::Value;

#[cfg(feature = "nuget")]
use super::msbuild;
use super::{
    ConfigFile, Evidence, Project, RoutingOracle, check_files, is_public_url, read_config,
};

const RUBYGEMS: [&str; 2] = ["https://rubygems.org", "https://www.rubygems.org"];
const PUB_DEV: [&str; 2] = ["https://pub.dev", "https://pub.dartlang.org"];
const PACKAGIST: [&str; 2] = ["https://repo.packagist.org", "https://packagist.org"];

const MIRROR_PREFIX: &str = "BUNDLE_MIRROR__";

pub(super) fn bundler(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    let environment =
        oracle
            .var_names(MIRROR_PREFIX)
            .into_iter()
            .map(|name| match oracle.var(&name) {
                Ok(mirror) => Evidence::rerouted_if(
                    mirror.is_some_and(|mirror| !is_public_url(&mirror, &RUBYGEMS)),
                ),
                Err(unknown) => unknown,
            });
    let gemfiles = project.manifests.iter().map(|m| gemfile(&m.content));
    Evidence::first(
        environment
            .chain(std::iter::once_with(|| {
                named_manifest(oracle, "BUNDLE_GEMFILE", gemfile)
            }))
            .chain(std::iter::once_with(|| {
                bundle_configs(oracle, &project.dir)
                    .map_or_else(|unknown| unknown, |files| check_files(files, bundle_config))
            }))
            .chain(gemfiles),
    )
}

fn bundle_configs(oracle: &RoutingOracle, dir: &Path) -> Result<Vec<PathBuf>, Evidence> {
    let mut files: Vec<PathBuf> = config_ancestors(dir)
        .map(|dir| dir.join(".bundle").join("config"))
        .collect();
    files.extend(
        oracle
            .var_path("BUNDLE_APP_CONFIG")?
            .map(|dir| dir.join("config")),
    );
    files.extend(
        oracle
            .var_path("BUNDLE_USER_HOME")?
            .map(|dir| dir.join("config")),
    );
    files.extend(oracle.var_path("BUNDLE_USER_CONFIG")?);
    files.extend(oracle.in_home(".bundle/config"));
    Ok(files)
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

/// A `.bundle/config`: YAML lines such as `BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: "url"`.
fn bundle_config(content: &str) -> Evidence {
    // Another Gemfile, which is not read.
    if content
        .lines()
        .any(|line| line.trim().starts_with("BUNDLE_GEMFILE:"))
    {
        return Evidence::Unknown;
    }
    let mirrored = content.lines().any(|line| {
        let line = line.trim().trim_start_matches(['"', '\'']);
        line.starts_with(MIRROR_PREFIX)
            && !line.rsplit_once(": ").is_some_and(|(_, mirror)| {
                is_public_url(mirror.trim_matches(['"', '\'']), &RUBYGEMS)
            })
    });
    Evidence::rerouted_if(mirrored)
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

pub(super) fn dart(oracle: &RoutingOracle) -> Evidence {
    match oracle.var("PUB_HOSTED_URL") {
        Ok(url) => Evidence::rerouted_if(url.is_some_and(|url| !is_public_url(&url, &PUB_DEV))),
        Err(unknown) => unknown,
    }
}

pub(super) fn composer(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    let manifests = project.manifests.iter().map(|m| repositories(&m.content));
    let named = std::iter::once_with(|| named_manifest(oracle, "COMPOSER", repositories));
    Evidence::first(manifests.chain(named).chain(std::iter::once_with(|| {
        composer_configs(oracle)
            .map_or_else(|unknown| unknown, |files| check_files(files, repositories))
    })))
}

/// `config.json` of `COMPOSER_HOME` and of its per-system defaults.
fn composer_configs(oracle: &RoutingOracle) -> Result<Vec<PathBuf>, Evidence> {
    let mut homes: Vec<PathBuf> = Vec::new();
    homes.extend(oracle.var_path("COMPOSER_HOME")?);
    homes.extend(oracle.in_home(".composer"));
    homes.extend(oracle.config_home()?.map(|config| config.join("composer")));
    homes.extend(oracle.var_path("APPDATA")?.map(|dir| dir.join("Composer")));
    Ok(homes
        .into_iter()
        .map(|home| home.join("config.json"))
        .collect())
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
