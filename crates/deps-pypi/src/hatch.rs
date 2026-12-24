//! What Hatch environments say about package indexes, in `[tool.hatch]` and in `hatch.toml`.

use std::path::Path;

use deps_core::config_trust::may_exist;
use deps_core::fs_probe::config_ancestors;
use deps_core::mtime_cache::{DEFAULT_MAX_CACHED_FILES, MtimeFileCache};
use deps_core::operator_routing::{ADDING_INDEX_VARS, INDEX_VARS, UnreadSource};
use toml_span::value::{Table, Value};

use crate::config::{IndexDeclaration, UnreadDeclarations};

const HATCH_TOML: &str = "hatch.toml";

/// What the environments of one Hatch table say about indexes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct HatchReading {
    /// The strongest declaration read.
    declared: IndexDeclaration,
    /// Whether some of it could not be read, which declares nothing.
    unread: bool,
}

impl HatchReading {
    const UNREAD: Self = Self {
        declared: IndexDeclaration::Silent,
        unread: true,
    };

    fn merge(self, other: Self) -> Self {
        Self {
            declared: self.declared.max(other.declared),
            unread: self.unread || other.unread,
        }
    }

    /// Adds what was read to `found`, naming `source` when some of it was not.
    fn add_to(self, found: &mut UnreadDeclarations, source: impl FnOnce() -> UnreadSource) {
        found.everything = found.everything.max(self.declared);
        if self.unread {
            found.unread.insert(source());
        }
    }
}

/// What the `env-vars` of the environments of `hatch`, the `[tool.hatch]` table or the root of a
/// `hatch.toml`, declare.
pub(crate) fn declaration(hatch: &Table<'_>) -> HatchReading {
    let Some(environments) = hatch.get("envs") else {
        return HatchReading::default();
    };
    let Some(environments) = environments.as_table() else {
        return HatchReading::UNREAD;
    };
    environments
        .values()
        .map(|environment| {
            environment
                .as_table()
                .map_or(HatchReading::UNREAD, environment_declaration)
        })
        .fold(HatchReading::default(), HatchReading::merge)
}

fn environment_declaration(environment: &Table<'_>) -> HatchReading {
    let Some(variables) = environment.get("env-vars") else {
        return HatchReading::default();
    };
    let Some(variables) = variables.as_table() else {
        return HatchReading::UNREAD;
    };
    HatchReading {
        declared: variables
            .iter()
            .filter(|(name, _)| INDEX_VARS.contains(&name.name.as_ref()))
            .map(|(name, value)| variable_declaration(&name.name, value))
            .max()
            .unwrap_or_default(),
        unread: false,
    }
}

/// What the `[tool.hatch]` table of the `pyproject.toml` text `content` declares. It adds no
/// index to the manifest's chain, so it is read with the declarations the parser does not turn
/// into one.
pub(crate) fn manifest_declaration(content: &str) -> UnreadDeclarations {
    let mut found = UnreadDeclarations::default();
    if !content.contains("hatch") {
        return found;
    }
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        return found;
    };
    document
        .as_table()
        .and_then(|root| root.get("tool")?.as_table()?.get("hatch")?.as_table())
        .map(declaration)
        .unwrap_or_default()
        .add_to(&mut found, || {
            UnreadSource::new("[tool.hatch] of pyproject.toml")
        });
    found
}

/// An index variable that is set is a declaration, at least [`IndexDeclaration::Public`].
fn variable_declaration(name: &str, value: &Value<'_>) -> IndexDeclaration {
    let adds = ADDING_INDEX_VARS.contains(&name);
    let Some(urls) = value.as_str() else {
        return IndexDeclaration::Replaces;
    };
    urls.split_whitespace()
        .map(|url| {
            if adds {
                IndexDeclaration::beside_default(url)
            } else {
                IndexDeclaration::in_place_of_default(url)
            }
        })
        .fold(IndexDeclaration::Public, Ord::max)
}

/// The `hatch.toml` files beside and above a `pyproject.toml`, parsed once per change.
#[derive(Debug)]
pub(crate) struct HatchFiles(MtimeFileCache<HatchReading>);

impl Default for HatchFiles {
    fn default() -> Self {
        Self(MtimeFileCache::new(
            DEFAULT_MAX_CACHED_FILES,
            "hatch config",
        ))
    }
}

impl HatchFiles {
    /// What the `hatch.toml` of `manifest_dir` and those above it declare about every
    /// dependency. One that is there and cannot be read or parsed declares nothing.
    pub(crate) fn declarations(&self, manifest_dir: &Path) -> UnreadDeclarations {
        let mut found = UnreadDeclarations::default();
        for dir in config_ancestors(manifest_dir) {
            let path = dir.join(HATCH_TOML);
            let parsed = self.0.get_or_parse(&path, |content| {
                deps_core::parse_toml_checked(content)
                    .ok()
                    .and_then(|document| document.as_table().map(declaration))
                    .unwrap_or(HatchReading::UNREAD)
            });
            let reading = match parsed {
                Some(reading) => *reading,
                None if may_exist(&path) => HatchReading::UNREAD,
                None => HatchReading::default(),
            };
            reading.add_to(&mut found, || UnreadSource::file(&path));
            found.inputs.push(path);
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(toml: &str) -> HatchReading {
        let document = deps_core::parse_toml_checked(toml).unwrap();
        declaration(document.as_table().unwrap())
    }

    fn declared(toml: &str) -> IndexDeclaration {
        reading(toml).declared
    }

    #[test]
    fn environment_variables_are_judged_by_value() {
        let env = |line: &str| format!("[envs.default.env-vars]\n{line}");
        for (line, expected) in [
            (
                "PIP_INDEX_URL = \"https://r.example/simple\"",
                IndexDeclaration::Replaces,
            ),
            (
                "PIP_EXTRA_INDEX_URL = \"https://r.example/simple\"",
                IndexDeclaration::Adds,
            ),
            (
                "UV_INDEX_URL = \"https://pypi.org/simple\"",
                IndexDeclaration::Public,
            ),
            ("UV_INDEX = 1", IndexDeclaration::Replaces),
            (
                "OTHER = \"https://r.example/simple\"",
                IndexDeclaration::Silent,
            ),
        ] {
            assert_eq!(declared(&env(line)), expected, "{line}");
        }
        for unreadable in [
            "envs = 1",
            "[envs]\ndefault = 1",
            "[envs.default]\nenv-vars = 1",
        ] {
            assert_eq!(reading(unreadable), HatchReading::UNREAD, "{unreadable}");
        }
    }
}
