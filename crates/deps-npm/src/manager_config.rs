//! Registry routing declared in Yarn's, pnpm's and Bun's own config files (#2451).
//!
//! Only registry URLs are read, never a token or password key. The URLs go through the same
//! tier-gated validation as `.npmrc` values (see [`crate::config`]).

use std::collections::HashMap;

use yaml_rust2::{Yaml, YamlLoader};

/// The file names read besides `.npmrc`, in precedence order.
pub(crate) const FILE_NAMES: [&str; 4] = [
    ".yarnrc.yml",
    ".yarnrc",
    "pnpm-workspace.yaml",
    "bunfig.toml",
];

/// The raw, unvalidated registry URLs of one config file.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Routes {
    pub(crate) registry: Option<String>,
    /// Keyed by scope including its leading `@`.
    pub(crate) scoped: HashMap<String, String>,
    /// The file could not be parsed, so a route it declares may be missing.
    pub(crate) malformed: bool,
}

impl Routes {
    fn set_default(&mut self, url: &str) {
        self.registry = Some(url.to_owned());
    }

    fn set_scope(&mut self, scope: &str, url: &str) {
        let scope = scope.strip_prefix('@').unwrap_or(scope);
        self.scoped.insert(format!("@{scope}"), url.to_owned());
    }
}

/// Parses the routes of the file called `file_name`; an unreadable file declares none.
pub(crate) fn parse(file_name: &str, content: &str) -> Routes {
    match file_name {
        ".yarnrc.yml" => parse_yaml(content, ".yarnrc.yml", yarn_routes),
        ".yarnrc" => yarn_classic_routes(content),
        "pnpm-workspace.yaml" => parse_yaml(content, "pnpm-workspace.yaml", pnpm_routes),
        "bunfig.toml" | ".bunfig.toml" => bun_routes(content),
        _ => Routes::default(),
    }
}

fn parse_yaml(content: &str, file_name: &'static str, read: fn(&Yaml, &mut Routes)) -> Routes {
    let mut routes = Routes::default();
    if deps_core::check_yaml_bounds(content, file_name).is_err() {
        routes.malformed = true;
        return routes;
    }
    match YamlLoader::load_from_str(content) {
        Ok(documents) => {
            if let Some(root) = documents.first() {
                read(root, &mut routes);
            }
        }
        Err(error) => {
            routes.malformed = true;
            tracing::warn!(file_name, %error, "cannot read registry routes");
        }
    }
    routes
}

fn yarn_routes(root: &Yaml, routes: &mut Routes) {
    if let Some(url) = root["npmRegistryServer"].as_str() {
        routes.set_default(url);
    }
    for (scope, entry) in root["npmScopes"].as_hash().into_iter().flatten() {
        if let (Some(scope), Some(url)) = (scope.as_str(), entry["npmRegistryServer"].as_str()) {
            routes.set_scope(scope, url);
        }
    }
}

/// Yarn classic's `.yarnrc`: one `key value` pair per line, either side optionally quoted, with
/// `registry` and `"@scope:registry"` as the routing keys.
fn yarn_classic_routes(content: &str) -> Routes {
    let mut routes = Routes::default();
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let (key, value) = (unquote_token(key), unquote_token(value.trim()));
        if key == "registry" {
            routes.set_default(value);
        } else if let Some(scope) = key
            .strip_suffix(":registry")
            .filter(|scope| scope.starts_with('@'))
        {
            routes.set_scope(scope, value);
        }
    }
    routes
}

fn unquote_token(token: &str) -> &str {
    token
        .strip_circumfix('"', '"')
        .or_else(|| token.strip_circumfix('\'', '\''))
        .unwrap_or(token)
}

/// `registries` is either scope (or `default`) to URL, or URL to an entry listing `scopes`.
fn pnpm_routes(root: &Yaml, routes: &mut Routes) {
    if let Some(url) = root["registry"].as_str() {
        routes.set_default(url);
    }
    for (key, value) in root["registries"].as_hash().into_iter().flatten() {
        let Some(key) = key.as_str() else { continue };
        match value.as_str() {
            Some(url) if key == "default" => routes.set_default(url),
            Some(url) => routes.set_scope(key, url),
            None => {
                for scope in value["scopes"].as_vec().into_iter().flatten() {
                    if let Some(scope) = scope.as_str() {
                        routes.set_scope(scope, key);
                    }
                }
            }
        }
    }
}

fn bun_routes(content: &str) -> Routes {
    let mut routes = Routes::default();
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        tracing::warn!("cannot read registry routes from bunfig.toml");
        routes.malformed = true;
        return routes;
    };
    let Some(install) = document
        .as_table()
        .and_then(|root| root.get("install"))
        .and_then(|install| install.as_table())
    else {
        return routes;
    };
    // A registry is a URL string or a table with a `url` key.
    let url_of = |value: &toml_span::Value<'_>| {
        value
            .as_str()
            .or_else(|| value.as_table()?.get("url")?.as_str())
            .map(str::to_owned)
    };
    if let Some(url) = install.get("registry").and_then(url_of) {
        routes.set_default(&url);
    }
    if let Some(scopes) = install.get("scopes").and_then(|value| value.as_table()) {
        for (scope, value) in scopes {
            if let Some(url) = url_of(value) {
                routes.set_scope(&scope.name, &url);
            }
        }
    }
    routes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope<'a>(routes: &'a Routes, name: &str) -> Option<&'a str> {
        routes.scoped.get(name).map(String::as_str)
    }

    #[test]
    fn reads_yarn_default_and_scoped_servers() {
        let routes = parse(
            ".yarnrc.yml",
            "npmRegistryServer: \"https://all.invalid\"\nnpmScopes:\n  types:\n    npmRegistryServer: https://npm.corp.invalid\n    npmAuthToken: secret\n",
        );
        assert_eq!(routes.registry.as_deref(), Some("https://all.invalid"));
        assert_eq!(scope(&routes, "@types"), Some("https://npm.corp.invalid"));
    }

    #[test]
    fn reads_yarn_classic_registry_lines() {
        let routes = parse(
            ".yarnrc",
            "# comment\nregistry \"https://npm.corp.invalid/\"\n\"@corp:registry\" \"https://scoped.invalid/\"\n--install.frozen true\n",
        );
        assert_eq!(
            routes.registry.as_deref(),
            Some("https://npm.corp.invalid/")
        );
        assert_eq!(scope(&routes, "@corp"), Some("https://scoped.invalid/"));
    }

    #[test]
    fn reads_both_pnpm_registries_shapes() {
        let routes = parse(
            "pnpm-workspace.yaml",
            "registry: https://all.invalid\nregistries:\n  '@a': https://a.invalid\n  https://b.invalid:\n    scopes: ['@b']\n",
        );
        assert_eq!(routes.registry.as_deref(), Some("https://all.invalid"));
        assert_eq!(scope(&routes, "@a"), Some("https://a.invalid"));
        assert_eq!(scope(&routes, "@b"), Some("https://b.invalid"));
    }

    #[test]
    fn reads_bun_string_and_table_forms() {
        let routes = parse(
            "bunfig.toml",
            "[install]\nregistry = { url = \"https://all.invalid\", token = \"t\" }\n[install.scopes]\na = \"https://a.invalid\"\n\"@b\" = { url = \"https://b.invalid\" }\n",
        );
        assert_eq!(routes.registry.as_deref(), Some("https://all.invalid"));
        assert_eq!(scope(&routes, "@a"), Some("https://a.invalid"));
        assert_eq!(scope(&routes, "@b"), Some("https://b.invalid"));
    }

    #[test]
    fn yarn_default_registry_is_public_and_broken_files_declare_nothing() {
        let routes = parse(
            ".yarnrc.yml",
            "npmRegistryServer: https://registry.yarnpkg.com/\n",
        );
        assert_eq!(
            routes.registry.as_deref(),
            Some("https://registry.yarnpkg.com/")
        );
        let broken = Routes {
            malformed: true,
            ..Routes::default()
        };
        assert_eq!(parse("bunfig.toml", "[install"), broken);
        assert_eq!(parse(".yarnrc.yml", "a: [\n"), broken);
    }
}
