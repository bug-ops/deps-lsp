//! Where pip, uv, PDM and Pipenv keep the login of an index, as their settings say it (#2666).
//!
//! Only names the places: nothing is read or run until the index is asked.

use deps_core::config_trust::OperatorEnvName;
use deps_core::fs_probe::{ConfigFile, read_config};
use deps_core::operator_routing::{
    AuthenticatePolicy, CredentialSources, IndexFile, IndexVariable, KeyringUse, LoginScope,
    OperatorIndex, ToolLogin,
};

use super::pip_conf::{PipKey, pip_settings};
use super::{ConfigSource, Level, RoutingOracle, Value, pip_files, uv_files};

/// A tool that reads an index setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tool {
    Pip,
    Uv,
    Pdm,
    Pipenv,
}

impl Tool {
    /// The tool reading `variable`, `None` for one of another ecosystem.
    pub(super) const fn of_variable(variable: IndexVariable) -> Option<Self> {
        match variable {
            IndexVariable::PipIndexUrl => Some(Self::Pip),
            IndexVariable::UvIndexUrl | IndexVariable::UvDefaultIndex => Some(Self::Uv),
            IndexVariable::PdmPypiUrl => Some(Self::Pdm),
            IndexVariable::PipenvPypiMirror => Some(Self::Pipenv),
            IndexVariable::PubHostedUrl
            | IndexVariable::MavenRepoCentral
            | IndexVariable::GradleMirror => None,
        }
    }

    /// The tool reading a file of `kind`, `None` for one of another ecosystem.
    pub(super) const fn of_file(kind: IndexFile) -> Option<Self> {
        match kind {
            IndexFile::PipConfig => Some(Self::Pip),
            IndexFile::UvConfig => Some(Self::Uv),
            IndexFile::PdmConfig => Some(Self::Pdm),
            IndexFile::BundleConfig | IndexFile::ComposerConfig | IndexFile::MavenSettings => None,
        }
    }
}

/// One index as a configuration names it, with what the same entry says about its login.
#[derive(Clone, Copy, Default)]
pub(super) struct Declaration<'a> {
    pub(super) url: &'a str,
    /// The name the tool knows the index by, which its login variables carry.
    pub(super) name: Option<&'a str>,
    pub(super) username: Option<&'a str>,
    pub(super) password: Option<&'a str>,
    pub(super) authenticate: AuthenticatePolicy,
}

/// The login settings of the operator's tools. PDM takes pip's keyring setting.
#[derive(Debug, Clone, Copy)]
pub(super) struct ToolSettings {
    pip: KeyringUse,
    uv: KeyringUse,
}

impl ToolSettings {
    /// Reads whether pip and uv use the keyring, from the environment and their configuration.
    pub(super) fn read(oracle: &RoutingOracle, dir: Option<&std::path::Path>) -> Self {
        Self {
            pip: pip_keyring(oracle, dir),
            uv: uv_keyring(oracle, dir),
        }
    }

    /// `index`, read by `tool`, with the login settings that apply to it. `file` is the
    /// operator-owned file that declared it, `None` for a variable.
    pub(super) fn attach(
        self,
        oracle: &RoutingOracle,
        tool: Tool,
        file: Option<&ConfigSource>,
        declared: Declaration<'_>,
        index: OperatorIndex,
    ) -> OperatorIndex {
        let env = oracle.env.as_ref();
        let scope = match file {
            Some(ConfigSource::Usable(_, scope)) => *scope,
            Some(ConfigSource::Other(_)) => LoginScope::HostBound,
            None => LoginScope::Any,
        };
        let sources = CredentialSources::in_home(oracle.home.as_ref(), scope)
            .with_netrc(env)
            .with_authenticate(declared.authenticate);
        let sources = match tool {
            Tool::Pip => sources.with_keyring(self.pip, env),
            Tool::Uv => sources.with_keyring(self.uv, env),
            // PDM has no such setting of its own, so pip's applies: on, off or by default.
            Tool::Pdm => {
                let name = declared.name.unwrap_or("pypi");
                sources
                    .with_keyring(self.pip, env)
                    .with_keyring_service(format!("pdm-pypi-{name}"))
            }
            Tool::Pipenv => sources,
        };
        // A variable's login is kept under the tool's name for the index, not under its host.
        let variables = match scope {
            LoginScope::Any => tool_variables(tool, declared.name),
            LoginScope::HostBound => None,
        };
        let from_env =
            variables.and_then(|(user, password)| ToolLogin::from_env(env, &user, &password));
        let from_file = match file {
            Some(ConfigSource::Usable(path, _)) => {
                ToolLogin::from_file(path, declared.username, declared.password)
            }
            Some(ConfigSource::Other(_)) | None => None,
        };
        index
            .with_tool_login(from_env)
            .with_tool_login(from_file)
            .with_credentials(sources)
    }
}

/// The variables that give `tool` the login of the index it knows as `name`.
fn tool_variables(tool: Tool, name: Option<&str>) -> Option<(OperatorEnvName, OperatorEnvName)> {
    match tool {
        Tool::Uv => {
            let name: String = name?
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect();
            let variable = |suffix| OperatorEnvName::prefixed("UV_INDEX_", &name, suffix);
            Some((variable("USERNAME"), variable("PASSWORD")))
        }
        // PDM has such variables for its default index only.
        Tool::Pdm => (name.is_none() || name == Some("pypi")).then(|| {
            (
                OperatorEnvName::fixed("PDM_PYPI_USERNAME"),
                OperatorEnvName::fixed("PDM_PYPI_PASSWORD"),
            )
        }),
        Tool::Pip | Tool::Pipenv => None,
    }
}

/// What a `keyring-provider` value amounts to, `enabled` being when the tool asks one it was
/// told to use. A value the tool would reject turns it off.
fn provider(value: &str, enabled: KeyringUse) -> KeyringUse {
    match value.trim() {
        "subprocess" | "import" | "auto" => enabled,
        _ => KeyringUse::Disabled,
    }
}

/// The value of the highest level that sets one. A file of the project can only turn the
/// keyring off.
fn highest(found: impl IntoIterator<Item = (Level, bool, KeyringUse)>) -> Option<KeyringUse> {
    found
        .into_iter()
        .filter(|(_, usable, usage)| *usable || *usage == KeyringUse::Disabled)
        .map(|(level, _, usage)| (level, usage == KeyringUse::Disabled, usage))
        .max_by_key(|(level, disabled, _)| (*level, *disabled))
        .map(|(_, _, usage)| usage)
}

fn pip_keyring(oracle: &RoutingOracle, dir: Option<&std::path::Path>) -> KeyringUse {
    let enabled = KeyringUse::AfterRefusal;
    match oracle.var("PIP_KEYRING_PROVIDER") {
        Err(_) => return KeyringUse::Disabled,
        Ok(Some(value)) => return provider(&value, enabled),
        Ok(None) => {}
    }
    let mut found = Vec::new();
    for (level, file) in pip_files(oracle, dir).into_iter().flatten() {
        let ConfigFile::Text(content) = read_config(file.path()) else {
            continue;
        };
        let usable = matches!(file, ConfigSource::Usable(..));
        found.extend(
            pip_settings(&content)
                .into_iter()
                .flatten()
                .filter(|setting| setting.key == PipKey::KeyringProvider)
                .map(|setting| (level, usable, provider(setting.value, enabled))),
        );
    }
    highest(found).unwrap_or(KeyringUse::ByDefault)
}

fn uv_keyring(oracle: &RoutingOracle, dir: Option<&std::path::Path>) -> KeyringUse {
    let enabled = KeyringUse::BeforeRequest;
    match oracle.var("UV_KEYRING_PROVIDER") {
        Err(_) => return KeyringUse::Disabled,
        Ok(Some(value)) => return provider(&value, enabled),
        Ok(None) => {}
    }
    let mut found = Vec::new();
    for (level, file) in uv_files(oracle, dir).into_iter().flatten() {
        let ConfigFile::Text(content) = read_config(file.path()) else {
            continue;
        };
        let Ok(document) = deps_core::parse_toml_checked(&content) else {
            continue;
        };
        let Some(uv) = document.as_table() else {
            continue;
        };
        let usable = matches!(file, ConfigSource::Usable(..));
        let pip = uv.get("pip").and_then(Value::as_table);
        found.extend(
            [Some(uv), pip]
                .into_iter()
                .flatten()
                .filter_map(|table| table.get("keyring-provider"))
                .map(|value| {
                    let usage = value
                        .as_str()
                        .map_or(KeyringUse::Disabled, |value| provider(value, enabled));
                    (level, usable, usage)
                }),
        );
    }
    highest(found).unwrap_or(KeyringUse::Unset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_highest_level_wins_and_a_project_file_only_turns_the_keyring_off() {
        use KeyringUse::{AfterRefusal, Disabled};
        assert_eq!(
            highest([
                (Level::Machine, true, Disabled),
                (Level::User, true, AfterRefusal),
            ]),
            Some(AfterRefusal)
        );
        assert_eq!(highest([(Level::Higher, false, AfterRefusal)]), None);
        assert_eq!(
            highest([
                (Level::User, true, AfterRefusal),
                (Level::Higher, false, Disabled),
            ]),
            Some(Disabled)
        );
        assert_eq!(
            highest([
                (Level::User, true, AfterRefusal),
                (Level::User, true, Disabled),
            ]),
            Some(Disabled)
        );
    }
}
