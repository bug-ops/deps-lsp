//! Cargo: source replacement in the configuration and its variables, `[patch]` and `[replace]`
//! in manifests.

use std::path::{Path, PathBuf};

use deps_core::fs_probe::config_ancestors;
use toml_span::value::{Table, Value};

use super::{Evidence, Project, RoutingOracle, check_file, check_files};

/// The names a `[patch]` table of the default registry can have.
const CRATES_IO: [&str; 4] = [
    "crates-io",
    "https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io",
    "https://index.crates.io",
];

pub(super) fn evidence(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    if !oracle.var_names("CARGO_SOURCE_").is_empty() {
        return Evidence::Rerouted;
    }
    match oracle.var("CARGO_REGISTRIES_CRATES_IO_INDEX") {
        Ok(None) => {}
        Ok(Some(_)) => return Evidence::Rerouted,
        Err(unknown) => return unknown,
    }
    let cargo_home = match oracle.var_path("CARGO_HOME") {
        Ok(set) => set.or_else(|| oracle.in_home(".cargo")),
        Err(unknown) => return unknown,
    };
    let configs = |dir: &Path| ["config.toml", "config"].map(|name| dir.join(name));
    let config_paths = config_ancestors(&project.dir)
        .flat_map(|dir| configs(&dir.join(".cargo")))
        .chain(cargo_home.iter().flat_map(|dir| configs(dir)));
    let configured = check_files(config_paths, |config| configuration(config, project.name));
    let named = |content: &str| patches(content, project.name);
    let manifests = config_ancestors(&project.dir)
        .map(|dir| dir.join("Cargo.toml"))
        .filter(|path| !project.supersedes(path));
    Evidence::first(
        std::iter::once(configured)
            .chain(project.manifests.iter().map(|m| named(&m.content)))
            .chain(manifests.map(|path: PathBuf| check_file(&path, named))),
    )
}

/// Where a configuration file sends the default registry's crate `name`.
fn configuration(content: &str, name: &str) -> Evidence {
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        return Evidence::Unknown;
    };
    let Some(root) = document.as_table() else {
        return Evidence::Default;
    };
    // Neither an included file nor a crate under `paths` is read.
    if root.get("include").is_some() || root.get("paths").is_some() {
        return Evidence::Unknown;
    }
    let index = root
        .get("registries")
        .and_then(Value::as_table)
        .and_then(|registries| registries.get("crates-io"))
        .and_then(Value::as_table)
        .is_some_and(|crates_io| crates_io.get("index").is_some());
    Evidence::first([
        sources(root),
        Evidence::rerouted_if(index),
        patch_tables(root, name),
    ])
}

/// Any key of the `crates-io` source moves it, as does `replace-with` on any other source.
fn sources(root: &Table<'_>) -> Evidence {
    let Some(sources) = root.get("source") else {
        return Evidence::Default;
    };
    let Some(sources) = sources.as_table() else {
        return Evidence::Unknown;
    };
    Evidence::rerouted_if(sources.iter().any(|(key, source)| {
        source.as_table().is_none_or(|source| {
            if is_crates_io(&key.name) {
                !source.is_empty()
            } else {
                source.get("replace-with").is_some()
            }
        })
    }))
}

/// Whether `source` names the default registry, compared as Cargo canonicalises a URL.
fn is_crates_io(source: &str) -> bool {
    let source = source.trim_end_matches('/').to_ascii_lowercase();
    CRATES_IO.contains(&source.strip_suffix(".git").unwrap_or(&source))
}

/// Whether the manifest `content` patches or replaces the default registry's crate `name`.
fn patches(content: &str, name: &str) -> Evidence {
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        return Evidence::Unknown;
    };
    document
        .as_table()
        .map_or(Evidence::Default, |root| patch_tables(root, name))
}

fn patch_tables(root: &Table<'_>, name: &str) -> Evidence {
    let table = |key: &str| {
        root.get(key)
            .map(|value| value.as_table().ok_or(Evidence::Unknown))
            .transpose()
    };
    let (patch, replace) = match (table("patch"), table("replace")) {
        (Ok(patch), Ok(replace)) => (patch, replace),
        (Err(unknown), _) | (_, Err(unknown)) => return unknown,
    };
    let wanted = crate_key(name);

    let patched = patch.into_iter().flatten().any(|(source, entries)| {
        is_crates_io(&source.name)
            && entries
                .as_table()
                .is_none_or(|entries| patches_crate(entries, &wanted))
    });
    let replaced = replace
        .into_iter()
        .flatten()
        .any(|(spec, _)| crate_key(spec_name(&spec.name)) == wanted);
    Evidence::rerouted_if(patched || replaced)
}

fn patches_crate(entries: &Table<'_>, wanted: &str) -> bool {
    entries.iter().any(|(key, entry)| {
        let renamed = entry
            .as_table()
            .and_then(|entry| entry.get("package"))
            .and_then(Value::as_str);
        crate_key(renamed.unwrap_or(&key.name)) == wanted
    })
}

/// The crate named by a `[replace]` key such as `name:1.0` or `url#name@1.0`.
fn spec_name(spec: &str) -> &str {
    let spec = spec.rsplit_once('#').map_or(spec, |(_, name)| name);
    spec.split([':', '@']).next().unwrap_or(spec)
}

/// Crates.io treats `-` and `_`, and letter case, as the same name.
fn crate_key(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cargo_include_is_not_read() {
        for config in [
            "include = [\"mirror.toml\"]",
            "include=\"mirror.toml\"",
            "\"include\" = [\"mirror.toml\"]",
            "[[include]]\npath = \"mirror.toml\"",
            "[[ include ]]\npath = \"mirror.toml\"",
        ] {
            assert_eq!(configuration(config, "x"), Evidence::Unknown, "{config}");
        }
        for config in [
            "# include = []",
            "[build]\nincluded = 1",
            "[build]\nrustflags = [\"include\"]",
            "[source.crates-io]",
        ] {
            assert_eq!(configuration(config, "x"), Evidence::Default, "{config}");
        }
    }

    #[test]
    fn a_patch_or_replacement_of_the_crate_reroutes_it() {
        for manifest in [
            "[patch.crates-io]\nmy_crate = { path = \"x\" }",
            "[patch.\"https://github.com/rust-lang/crates.io-index\"]\nmy-crate = { git = \"g\" }",
            "[patch.crates-io]\nalias = { package = \"My-Crate\", path = \"x\" }",
            "[replace]\n\"my-crate:1.0.0\" = { path = \"x\" }",
            "[replace]\n\"https://github.com/rust-lang/crates.io-index#my-crate@1.0.0\" = { path = \"x\" }",
        ] {
            assert_eq!(
                patches(manifest, "my-crate"),
                Evidence::Rerouted,
                "{manifest}"
            );
        }
        for manifest in [
            "[patch.crates-io]\nother = { path = \"x\" }",
            "[patch.crates-io]\nmy-crate = { package = \"other\", path = \"x\" }",
            "[patch.\"https://github.com/o/r\"]\nmy-crate = { path = \"x\" }",
            "[dependencies]\nmy-crate = \"1\"",
        ] {
            assert_eq!(
                patches(manifest, "my-crate"),
                Evidence::Default,
                "{manifest}"
            );
        }
        assert_eq!(patches("[patch", "my-crate"), Evidence::Unknown);
    }
}
