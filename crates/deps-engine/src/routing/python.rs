//! `PyPI`: the index settings of pip, uv, pipenv, PDM and Poetry.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use deps_core::config_trust::{MachineFile, OperatorEnvVar, may_exist};
use deps_core::fs_probe::{ConfigFile, config_ancestors, read_config};
use deps_core::operator_routing::pip_files::{PipIncludes, PipSource, is_network_share};
use deps_core::operator_routing::{
    INDEX_VARS, IndexFile, IndexVariable, OperatorRoute, OperatorSetting, is_public_pypi_index,
};
use toml_span::value::{Table, Value};

mod indexes;
mod logins;
mod pip_conf;

use indexes::{Collected, is_extra_variable, pdm_entries, uv_entries};
use logins::{Declaration, Tool};
use pip_conf::{PipKey, PipSetting, pip_settings};

use super::follow::MAX_FILES;
use super::{
    ConfigSource, Evidence, Finding, Project, PublicUrlLogin, RoutingOracle, check_file,
    check_files, finding, route_to, variable, verdict,
};

/// Variables naming requirements files read on every run, options included.
const INCLUDE_VARS: [&str; 3] = ["PIP_CONSTRAINT", "PIP_REQUIREMENT", "UV_CONSTRAINT"];

pub(super) fn evidence(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    Evidence::first(
        std::iter::once_with(|| verdict(operator(oracle, Some(&project.dir))))
            .chain(std::iter::once_with(|| manifests(project))),
    )
}

/// The operator's environment and pip, uv and PDM configuration. Without a project directory
/// only the user's and the machine's files are read.
pub(super) fn operator(oracle: &RoutingOracle, dir: Option<&Path>) -> Finding {
    scan(oracle, dir, &mut Scan::Everything)
}

/// Where the operator's settings send `PyPI` packages: to the index that does nothing but
/// replace the public one, to the indexes they have searched, else away from the public
/// registry.
pub(super) fn route(oracle: &RoutingOracle, dir: Option<&Path>) -> OperatorRoute {
    route_to(operator(oracle, dir), || named_indexes(oracle, dir))
}

/// The indexes every supported setting names, when no other setting says anything. Anything
/// unreadable, unusable or in disagreement answers `None`.
fn named_indexes(oracle: &RoutingOracle, dir: Option<&Path>) -> Option<OperatorRoute> {
    let mut collected = Collected::new(oracle, dir);
    collected.environment(oracle, dir)?;
    if scan(oracle, dir, &mut Scan::Collecting(&mut collected)).is_some() {
        return None;
    }
    collected.route()
}

/// What a scan does with the settings that name indexes.
enum Scan<'a> {
    /// Counts them like every other.
    Everything,
    /// Passes over the index variables, already read, and over the indexes a configuration file
    /// names in a way that is followed, which it collects.
    Collecting(&'a mut Collected),
}

impl Scan<'_> {
    fn passes_over(&self, name: &str) -> bool {
        match self {
            Self::Everything => false,
            Self::Collecting(_) => {
                IndexVariable::PYPI
                    .iter()
                    .any(|variable| variable.name() == name)
                    || is_extra_variable(name)
            }
        }
    }

    /// Takes the index the file `source` of kind `kind` declares in the place of the public one,
    /// `false` when it must count as a setting against the public registry.
    fn declare(
        &mut self,
        oracle: &RoutingOracle,
        source: &ConfigSource,
        kind: IndexFile,
        declaration: Declaration<'_>,
    ) -> bool {
        match (
            self,
            Tool::of_file(kind),
            source.index(kind, declaration.url),
        ) {
            (Self::Collecting(collected), Some(tool), Some(index)) => {
                collected.default_index(oracle, tool, Some(source), declaration, index);
                true
            }
            (Self::Everything | Self::Collecting(_), _, _) => false,
        }
    }
}

fn scan(oracle: &RoutingOracle, dir: Option<&Path>, mode: &mut Scan<'_>) -> Finding {
    let includes = RefCell::default();
    environment(oracle, dir, &includes, mode)
        .or_else(|| configuration(oracle, dir, &includes, mode))
}

fn environment(
    oracle: &RoutingOracle,
    dir: Option<&Path>,
    includes: &RefCell<Includes>,
    mode: &Scan<'_>,
) -> Finding {
    let judged = |name: &'static str, check: &dyn Fn(&str) -> Evidence| {
        let evidence = oracle.var(name).map_or_else(
            |unknown| unknown,
            |value| value.map_or(Evidence::Default, |value| check(&value)),
        );
        finding(variable(name), evidence)
    };
    let indexes = |value: &str| {
        Evidence::rerouted_if(
            value
                .split_whitespace()
                .any(|url| !oracle.public_url_login.is_public(url)),
        )
    };
    let switch = |value: &str| Evidence::rerouted_if(is_truthy(value));
    let links = |_: &str| Evidence::Rerouted;
    let files = |value: &str| {
        Evidence::first(
            value
                .split_whitespace()
                .map(|file| includes.borrow_mut().judge(file, dir)),
        )
    };
    INDEX_VARS
        .into_iter()
        .filter(|name| !mode.passes_over(name))
        .find_map(|name| judged(name, &indexes))
        .or_else(|| {
            ["PIP_NO_INDEX", "UV_NO_INDEX"]
                .into_iter()
                .find_map(|name| judged(name, &switch))
        })
        .or_else(|| {
            ["PIP_FIND_LINKS", "UV_FIND_LINKS"]
                .into_iter()
                .find_map(|name| judged(name, &links))
        })
        .or_else(|| {
            INCLUDE_VARS
                .into_iter()
                .find_map(|name| judged(name, &files))
        })
}

/// The requirements files the operator's settings name, read once however often they are named.
#[derive(Debug, Default)]
struct Includes {
    named: usize,
    files: PipIncludes,
}

impl Includes {
    /// A requirements file read on every run. A relative one depends on where the tool is
    /// started, so every file of that name from the project upwards counts; a URL, a network share, a
    /// path below a home directory, or a file found nowhere, absolute or not, cannot be judged. So do more
    /// names than any real configuration holds.
    fn judge(&mut self, target: &str, dir: Option<&Path>) -> Evidence {
        self.named += 1;
        if self.named > MAX_FILES
            || target.contains("://")
            || target.starts_with('~')
            || is_network_share(target)
        {
            return Evidence::Unknown;
        }
        let path = Path::new(target);
        let candidates: Vec<PathBuf> = if path.is_absolute() {
            vec![path.to_path_buf()]
        } else {
            above(dir).map(|dir| dir.join(path)).collect()
        };
        let found: Vec<PathBuf> = candidates
            .into_iter()
            .filter(|path| may_exist(path))
            .collect();
        if found.is_empty() {
            return Evidence::Unknown;
        }
        Evidence::first(found.iter().map(|path| {
            if self.files.has_walked(path) {
                return Evidence::Default;
            }
            check_file(path, |content| walked(&mut self.files, path, content))
        }))
    }
}

/// Where a configuration file ranks among those its tool merges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Machine,
    User,
    /// Above the user's: the project's environment, or a file a variable names.
    Higher,
}

/// What names the public index with more precedence than a level's configuration files.
#[derive(Debug, Clone, Copy)]
struct Overrides {
    environment: bool,
    user: bool,
}

impl Overrides {
    /// Whether the tool never uses the default index a file of `level` names.
    const fn cover(self, level: Level) -> bool {
        match level {
            Level::Machine => self.environment || self.user,
            Level::User => self.environment,
            Level::Higher => false,
        }
    }
}

/// Whether `value` names the public index and nothing else.
fn is_public_value(value: &str, login: PublicUrlLogin) -> bool {
    !value.trim().is_empty() && value.split_whitespace().all(|url| login.is_public(url))
}

/// Whether the operator's own `files` name the public index as the default one and none of
/// them another. `declared` answers `None` for a file that sets no default index.
fn name_public_default(
    files: &[ConfigSource],
    login: PublicUrlLogin,
    declared: fn(&str, PublicUrlLogin) -> Option<bool>,
) -> bool {
    let mut public = false;
    for file in files {
        match read_config(file.path()) {
            ConfigFile::Missing => {}
            ConfigFile::Unreadable => return false,
            ConfigFile::Text(content) => match declared(&content, login) {
                Some(false) => return false,
                Some(true) => public |= matches!(file, ConfigSource::Usable(..)),
                None => {}
            },
        }
    }
    public
}

fn pip_overrides(oracle: &RoutingOracle, dir: Option<&Path>) -> Result<Overrides, Evidence> {
    Ok(Overrides {
        environment: oracle
            .var("PIP_INDEX_URL")?
            .is_some_and(|value| is_public_value(&value, oracle.public_url_login)),
        user: name_public_default(
            &merged_user_pip_files(oracle, dir)?,
            oracle.public_url_login,
            pip_default,
        ),
    })
}

/// The files of the user's level pip merges on this platform: the one `PIP_CONFIG_FILE` names,
/// else the per-user ones.
fn merged_user_pip_files(
    oracle: &RoutingOracle,
    dir: Option<&Path>,
) -> Result<Vec<ConfigSource>, Evidence> {
    if let Some(path) = oracle.env_path(OperatorEnvVar::PipConfigFile)?
        && may_exist(path.as_path())
    {
        return Ok(vec![oracle.named_by_variable(path, dir)]);
    }
    let home = |file: &'static str| {
        oracle
            .home
            .as_ref()
            .map(|home| ConfigSource::standard(home.join(file)))
    };
    let mut files = Vec::new();
    if cfg!(windows) {
        files.extend(home("pip/pip.ini"));
        files.extend(
            oracle
                .env_path(OperatorEnvVar::AppData)?
                .map(|data| oracle.under_variable(data.join("pip").join("pip.ini"), dir)),
        );
    } else {
        files.extend(home(".pip/pip.conf"));
        let library = oracle.in_home("Library/Application Support/pip");
        if cfg!(target_os = "macos") && library.is_some_and(|library| library.is_dir()) {
            files.extend(home("Library/Application Support/pip/pip.conf"));
        } else {
            files.extend(oracle.user_config(dir, "pip", "pip.conf")?);
        }
    }
    Ok(files)
}

/// Whether the `[global]` `index-url` of a `pip.conf` is the public index, `None` without one.
fn pip_default(content: &str, login: PublicUrlLogin) -> Option<bool> {
    let Some(settings) = pip_settings(content) else {
        return Some(false);
    };
    settings
        .into_iter()
        .filter(|setting| setting.in_global && matches!(setting.key, PipKey::IndexUrl))
        .map(|setting| is_public_value(setting.value, login))
        .reduce(|all, public| all && public)
}

fn uv_overrides(oracle: &RoutingOracle, dir: Option<&Path>) -> Result<Overrides, Evidence> {
    let variable = match oracle.var("UV_DEFAULT_INDEX")? {
        Some(value) => Some(value),
        None => oracle.var("UV_INDEX_URL")?,
    };
    let user = match oracle.env_path(OperatorEnvVar::UvConfigFile)? {
        Some(path) => vec![oracle.named_by_variable(path, dir)],
        None if !uv_discovers_files(oracle)? => Vec::new(),
        None if cfg!(windows) => oracle
            .env_path(OperatorEnvVar::AppData)?
            .map(|data| oracle.under_variable(data.join("uv").join("uv.toml"), dir))
            .into_iter()
            .collect(),
        None => oracle
            .user_config(dir, "uv", "uv.toml")?
            .into_iter()
            .collect(),
    };
    Ok(Overrides {
        environment: variable.is_some_and(|value| is_public_value(&value, oracle.public_url_login)),
        user: name_public_default(&user, oracle.public_url_login, uv_default),
    })
}

/// Whether the default index of a `uv.toml`, its `index-url` or default `[[index]]`, is the
/// public one, `None` without one.
fn uv_default(content: &str, login: PublicUrlLogin) -> Option<bool> {
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        return Some(false);
    };
    let uv = document.as_table()?;
    let indexes = uv
        .get("index")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_table)
        .filter(|index| is_default_index(index))
        .map(|index| index.get("url").is_some_and(|url| all_public(url, login)));
    uv.get("index-url")
        .map(|url| all_public(url, login))
        .into_iter()
        .chain(indexes)
        .reduce(|all, public| all && public)
}

fn is_default_index(index: &Table<'_>) -> bool {
    index.get("default").and_then(Value::as_bool) == Some(true)
}

/// The user's and the machine's pip, uv and PDM configuration, and `uv.toml` and `pdm.toml`
/// above the project.
fn configuration(
    oracle: &RoutingOracle,
    dir: Option<&Path>,
    includes: &RefCell<Includes>,
    mode: &mut Scan<'_>,
) -> Finding {
    let listed = pip_files(oracle, dir).and_then(|files| Ok((files, pip_overrides(oracle, dir)?)));
    let pip = listed.map_or_else(
        |unknown| unknown,
        |(files, overrides)| {
            Evidence::first(files.iter().map(|(level, file)| {
                check_file(file.path(), |content| {
                    let mut extras = Vec::new();
                    let evidence = pip_config(
                        content,
                        dir,
                        &mut includes.borrow_mut(),
                        overrides.cover(*level),
                        oracle.public_url_login,
                        &mut |key, value| match (key, &*mode) {
                            (PipKey::ExtraIndexUrl, Scan::Collecting(_)) => {
                                extras.extend(value.split_whitespace().map(str::to_owned));
                                true
                            }
                            _ => {
                                let declaration = Declaration {
                                    url: value,
                                    ..Declaration::default()
                                };
                                key == PipKey::IndexUrl
                                    && mode.declare(oracle, file, IndexFile::PipConfig, declaration)
                            }
                        },
                    );
                    if let Scan::Collecting(collected) = mode {
                        collected.pip_file(oracle, file, *level, &extras);
                    }
                    evidence
                })
            }))
        },
    );
    finding(OperatorSetting::PipConfig, pip)
        .or_else(|| {
            let listed =
                uv_files(oracle, dir).and_then(|files| Ok((files, uv_overrides(oracle, dir)?)));
            let evidence = listed.map_or_else(
                |unknown| unknown,
                |(files, overrides)| {
                    Evidence::first(files.iter().map(|(level, file)| {
                        check_file(file.path(), |content| {
                            let overridden = overrides.cover(*level);
                            let login = oracle.public_url_login;
                            uv_config(content, overridden, login, &mut |uv| match mode {
                                Scan::Collecting(collected) => {
                                    if let Some(strategy) = uv.get("index-strategy") {
                                        collected.uv_strategy(strategy.as_str());
                                    }
                                    uv_entries(uv).map(|entries| {
                                        collected.uv_file(oracle, file, *level, overridden, entries)
                                    })
                                }
                                Scan::Everything => None,
                            })
                        })
                    }))
                },
            );
            finding(OperatorSetting::UvConfig, evidence)
        })
        .or_else(|| {
            let evidence = pdm_files(oracle, dir).map_or_else(
                |unknown| unknown,
                |files| {
                    Evidence::first(files.iter().map(|file| {
                        check_file(file.path(), |content| {
                            let login = oracle.public_url_login;
                            pdm_config(content, login, &mut |pypi| match mode {
                                Scan::Collecting(collected) => pdm_entries(pypi)
                                    .map(|entries| collected.pdm_file(oracle, file, entries)),
                                Scan::Everything => None,
                            })
                        })
                    }))
                },
            );
            finding(OperatorSetting::PdmConfig, evidence)
        })
}

/// The directories from the project upwards, none without a project.
fn above(dir: Option<&Path>) -> impl Iterator<Item = &Path> {
    dir.into_iter().flat_map(config_ancestors)
}

fn pdm_files(oracle: &RoutingOracle, dir: Option<&Path>) -> Result<Vec<ConfigSource>, Evidence> {
    let config = |dir: PathBuf| ConfigSource::Other(dir.join("pdm").join("config.toml"));
    let mut files: Vec<ConfigSource> = above(dir)
        .flat_map(|dir| ["pdm.toml", ".pdm.toml"].map(|name| ConfigSource::Other(dir.join(name))))
        .collect();
    files.extend(
        [
            "etc/xdg/pdm/config.toml",
            "Library/Application Support/pdm/config.toml",
        ]
        .map(|file| ConfigSource::Other(oracle.system(file))),
    );
    files.extend(config_dirs(oracle)?.map(config));
    files.extend(oracle.user_config(dir, "pdm", "config.toml")?);
    if let Some(home) = oracle.home.as_ref() {
        files.extend(
            [
                "Library/Application Support/pdm/config.toml",
                ".pdm/config.toml",
            ]
            .map(|file| ConfigSource::standard(home.join(file))),
        );
    }
    files.extend(oracle.env_path(OperatorEnvVar::LocalAppData)?.map(|data| {
        oracle.named_by_variable(data.join("pdm").join("pdm").join("config.toml"), dir)
    }));
    files.extend(oracle.var_path("PDM_CONFIG_FILE")?.map(ConfigSource::Other));
    Ok(files)
}

/// Whether any `url` in `table` or below is not the public index.
fn names_other_url(table: &Table<'_>, login: PublicUrlLogin) -> bool {
    table.iter().any(|(key, value)| {
        if key.name == "url" {
            !value.as_str().is_some_and(|url| login.is_public(url))
        } else {
            value
                .as_table()
                .is_some_and(|table| names_other_url(table, login))
        }
    })
}

/// The `[pypi]` table of a PDM configuration, which holds the index and any stored ones.
/// `collect` takes what it names, answering `None` when it does not follow the table and
/// `false` when an index of it cannot be used; without it every other index counts.
fn pdm_config(
    content: &str,
    login: PublicUrlLogin,
    collect: &mut dyn FnMut(&Table<'_>) -> Option<bool>,
) -> Evidence {
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        return Evidence::Unknown;
    };
    let Some(pypi) = document.as_table().and_then(|root| root.get("pypi")) else {
        return Evidence::Default;
    };
    let Some(pypi) = pypi.as_table() else {
        return Evidence::Rerouted;
    };
    match collect(pypi) {
        Some(taken) => Evidence::rerouted_if(!taken),
        None => Evidence::rerouted_if(names_other_url(pypi, login)),
    }
}

fn pip_files(
    oracle: &RoutingOracle,
    dir: Option<&Path>,
) -> Result<Vec<(Level, ConfigSource)>, Evidence> {
    let mut files: Vec<(Level, ConfigSource)> = [
        MachineFile::PipConf,
        MachineFile::XdgPipConf,
        MachineFile::LibraryPipConf,
    ]
    .map(|file| (Level::Machine, oracle.machine(file)))
    .into();
    files.push((
        Level::Machine,
        ConfigSource::Other(oracle.system("ProgramData/pip/pip.ini")),
    ));
    files.extend(config_dirs(oracle)?.map(|dir| {
        let file = dir.join("pip").join("pip.conf");
        (Level::Machine, ConfigSource::Other(file))
    }));
    files.extend(
        user_pip_files(oracle, dir)?
            .into_iter()
            .map(|file| (Level::User, file)),
    );
    let environments = oracle
        .var_path("VIRTUAL_ENV")?
        .into_iter()
        .chain(above(dir).map(|dir| dir.join(".venv")));
    files.extend(environments.flat_map(|venv| {
        ["pip.conf", "pip.ini"].map(|name| (Level::Higher, ConfigSource::Other(venv.join(name))))
    }));
    // The null device turns pip's configuration files off; reading the others only adds caution.
    if let Some(named) = oracle.var("PIP_CONFIG_FILE")?
        && !named.eq_ignore_ascii_case("nul")
        && named != "/dev/null"
    {
        files.extend(
            oracle
                .env_path(OperatorEnvVar::PipConfigFile)?
                .map(|path| (Level::Higher, oracle.named_by_variable(path, dir))),
        );
    }
    Ok(files)
}

/// The invoking user's own pip configuration files.
fn user_pip_files(
    oracle: &RoutingOracle,
    dir: Option<&Path>,
) -> Result<Vec<ConfigSource>, Evidence> {
    let mut files = Vec::new();
    files.extend(oracle.user_config(dir, "pip", "pip.conf")?);
    if let Some(home) = oracle.home.as_ref() {
        files.extend(
            [
                ".pip/pip.conf",
                "Library/Application Support/pip/pip.conf",
                "pip/pip.ini",
            ]
            .map(|file| ConfigSource::standard(home.join(file))),
        );
    }
    // ASSUMPTION: `%APPDATA%` is user-level, being where pip reads it on Windows.
    files.extend(
        oracle
            .env_path(OperatorEnvVar::AppData)?
            .map(|data| oracle.under_variable(data.join("pip").join("pip.ini"), dir)),
    );
    Ok(files)
}

/// Whether uv still finds `uv.toml` files itself: not with a true `UV_NO_CONFIG`, nor when
/// `UV_CONFIG_FILE` names the one file it reads instead.
fn uv_discovers_files(oracle: &RoutingOracle) -> Result<bool, Evidence> {
    let off = oracle.var("UV_NO_CONFIG")?.is_some_and(|value| {
        ["1", "true", "yes", "on", "y", "t"]
            .iter()
            .any(|truthy| value.trim().eq_ignore_ascii_case(truthy))
    });
    let named = oracle.env_path(OperatorEnvVar::UvConfigFile)?;
    Ok(!off && !named.is_some_and(|path| may_exist(path.as_path())))
}

fn uv_files(
    oracle: &RoutingOracle,
    dir: Option<&Path>,
) -> Result<Vec<(Level, ConfigSource)>, Evidence> {
    let uv_toml = |dir: PathBuf| ConfigSource::Other(dir.join("uv").join("uv.toml"));
    // ASSUMPTION: a project's file is read even when uv would not, as it can only add caution.
    let mut files: Vec<(Level, ConfigSource)> = above(dir)
        .map(|dir| (Level::Higher, ConfigSource::Other(dir.join("uv.toml"))))
        .collect();
    if uv_discovers_files(oracle)? {
        files.push((Level::Machine, oracle.machine(MachineFile::UvToml)));
        files.extend(config_dirs(oracle)?.map(|dir| (Level::Machine, uv_toml(dir))));
        files.extend(
            oracle
                .user_config(dir, "uv", "uv.toml")?
                .map(|file| (Level::User, file)),
        );
        files.extend(oracle.env_path(OperatorEnvVar::AppData)?.map(|data| {
            let file = data.join("uv").join("uv.toml");
            (Level::User, oracle.under_variable(file, dir))
        }));
    }
    files.extend(
        oracle
            .env_path(OperatorEnvVar::UvConfigFile)?
            .map(|path| (Level::Higher, oracle.named_by_variable(path, dir))),
    );
    Ok(files)
}

fn config_dirs(oracle: &RoutingOracle) -> Result<impl Iterator<Item = PathBuf>, Evidence> {
    let dirs = oracle.var("XDG_CONFIG_DIRS")?.unwrap_or_default();
    Ok(dirs
        .split(':')
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .collect::<Vec<_>>()
        .into_iter())
}

/// The manifests named, and every `pyproject.toml` above the project: a uv workspace member
/// inherits its root's indexes.
pub(super) fn manifests(project: &Project<'_>) -> Evidence {
    let named = project
        .manifests
        .iter()
        .map(|manifest| match manifest.file_name() {
            "pyproject.toml" => pyproject(&manifest.content, project.name),
            "Pipfile" => pipfile(&manifest.content),
            _ => requirements(&manifest.path, &manifest.content),
        });
    let parents = config_ancestors(&project.dir)
        .map(|dir| dir.join("pyproject.toml"))
        .filter(|path| !project.supersedes(path));
    let hatch = config_ancestors(&project.dir).map(|dir| dir.join("hatch.toml"));
    Evidence::first(
        named
            .chain(std::iter::once_with(|| {
                check_files(parents, |content| pyproject(content, project.name))
            }))
            .chain(std::iter::once_with(|| check_files(hatch, hatch_file))),
    )
}

/// A `hatch.toml`, which holds what `[tool.hatch]` would.
fn hatch_file(content: &str) -> Evidence {
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        return Evidence::Unknown;
    };
    Evidence::rerouted_if(document.as_table().is_some_and(hatch_table))
}

fn is_truthy(value: &str) -> bool {
    !["0", "false", "no", "off"]
        .iter()
        .any(|falsy| value.trim().eq_ignore_ascii_case(falsy))
}

/// Reads a `pip.conf`: its keys in any section. `declare` takes a `[global]` `index-url`
/// naming another index, and each `[global]` `extra-index-url`, and says whether it takes it;
/// one it refuses counts like every other key. With `default_overridden`, pip never uses that
/// `[global]` `index-url`.
fn pip_config(
    content: &str,
    dir: Option<&Path>,
    includes: &mut Includes,
    default_overridden: bool,
    login: PublicUrlLogin,
    declare: &mut dyn FnMut(PipKey, &str) -> bool,
) -> Evidence {
    // pip reads nothing of a file it rejects, so what that was meant to set is unknown.
    let Some(settings) = pip_settings(content) else {
        return Evidence::Unknown;
    };
    for PipSetting {
        key,
        in_global,
        value,
    } in settings
    {
        let found = match key {
            PipKey::IndexUrl if in_global && default_overridden => Evidence::Default,
            PipKey::IndexUrl
                if in_global && !value.split_whitespace().all(|url| login.is_public(url)) =>
            {
                Evidence::rerouted_if(!declare(key, value))
            }
            PipKey::ExtraIndexUrl if in_global && declare(key, value) => Evidence::Default,
            PipKey::IndexUrl | PipKey::PypiUrl | PipKey::ExtraIndexUrl => {
                Evidence::rerouted_if(value.split_whitespace().any(|url| !login.is_public(url)))
            }
            PipKey::Constraint | PipKey::Requirement => Evidence::first(
                value
                    .split_whitespace()
                    .map(|file| includes.judge(file, dir)),
            ),
            PipKey::KeyringProvider => Evidence::Default,
            PipKey::FindLinks => Evidence::rerouted_if(!value.is_empty()),
            PipKey::NoIndex => Evidence::rerouted_if(!value.is_empty() && is_truthy(value)),
        };
        if found != Evidence::Default {
            return found;
        }
    }
    Evidence::Default
}

/// Whether an index value, or every one of a list, is the public index.
fn all_public(value: &Value<'_>, login: PublicUrlLogin) -> bool {
    let public = |value: &Value<'_>| value.as_str().is_some_and(|url| login.is_public(url));
    match value.as_array() {
        Some(values) => values.iter().all(public),
        None => public(value),
    }
}

/// Whether the `keys` naming indexes, `no-index` or `find-links` of `table` leave `PyPI`.
fn moves_index(table: &Table<'_>, keys: &[&str], login: PublicUrlLogin) -> bool {
    keys.iter().any(|key| {
        table
            .get(*key)
            .is_some_and(|value| !all_public(value, login))
    }) || table.get("no-index").and_then(Value::as_bool) == Some(true)
        || table.get("find-links").is_some()
}

/// Whether the list `value` holds anything but tables that `harmless` accepts.
fn lists_other(value: &Value<'_>, harmless: impl Fn(&Table<'_>) -> bool) -> bool {
    value.as_array().is_none_or(|entries| {
        entries
            .iter()
            .any(|entry| !entry.as_table().is_some_and(&harmless))
    })
}

/// A source entry without a URL, or with the public one.
fn has_public_url(source: &Table<'_>) -> bool {
    source
        .get("url")
        .is_none_or(|url| url.as_str().is_some_and(is_public_pypi_index))
}

/// Whether the variables a Hatch environment sets name another index.
fn hatch_table(hatch: &Table<'_>) -> bool {
    let moved = |variables: &Table<'_>| {
        variables.iter().any(|(name, value)| {
            INDEX_VARS.contains(&name.name.as_ref())
                && value.as_str().is_none_or(|urls| {
                    urls.split_whitespace()
                        .any(|url| !is_public_pypi_index(url))
                })
        })
    };
    let sets = |environment: &Table<'_>| {
        environment
            .get("env-vars")
            .is_some_and(|variables| variables.as_table().is_none_or(moved))
    };
    hatch.get("envs").is_some_and(|environments| {
        environments.as_table().is_none_or(|environments| {
            environments
                .iter()
                .any(|(_, environment)| environment.as_table().is_none_or(sets))
        })
    })
}

/// The index keys of a `uv.toml`, or of `[tool.uv]`. With `default_overridden`, uv never uses
/// the default index the table names.
fn uv_table(uv: &Table<'_>, default_overridden: bool, login: PublicUrlLogin) -> bool {
    const KEYS: [&str; 2] = ["index-url", "extra-index-url"];
    let top: &[&str] = if default_overridden {
        &["extra-index-url"]
    } else {
        &KEYS
    };
    // An explicit index serves only the packages bound to it by name.
    let harmless = |index: &Table<'_>| {
        index.get("explicit").and_then(Value::as_bool) == Some(true)
            || index.get("url").is_some_and(|url| all_public(url, login))
            || (default_overridden && is_default_index(index))
    };
    moves_index(uv, top, login)
        || uv
            .get("index")
            .is_some_and(|indexes| lists_other(indexes, harmless))
        || uv.get("pip").is_some_and(|pip| {
            pip.as_table()
                .is_none_or(|pip| moves_index(pip, &KEYS, login))
        })
}

/// The `pypi-options` of the project or of any of its pixi features.
fn pixi_table(pixi: &Table<'_>) -> bool {
    pixi.iter().any(|(key, value)| {
        if key.name == "pypi-options" {
            value.as_table().is_none_or(|options| {
                let keys = ["index-url", "extra-index-urls"];
                moves_index(options, &keys, PublicUrlLogin::Reroutes)
            })
        } else {
            value.as_table().is_some_and(pixi_table)
        }
    })
}

/// The indexes of a `uv.toml`. `collect` takes what it names, answering `None` when it does
/// not follow the file and `false` when an index of it cannot be used; without it every index
/// but the public one counts. With `default_overridden`, uv never uses the default index the
/// file names.
fn uv_config(
    content: &str,
    default_overridden: bool,
    login: PublicUrlLogin,
    collect: &mut dyn FnMut(&Table<'_>) -> Option<bool>,
) -> Evidence {
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        return Evidence::Unknown;
    };
    let Some(uv) = document.as_table() else {
        return Evidence::Default;
    };
    match collect(uv) {
        Some(taken) => Evidence::rerouted_if(!taken),
        None => Evidence::rerouted_if(uv_table(uv, default_overridden, login)),
    }
}

/// A name as PEP 503 compares it.
fn normalized(name: &str) -> String {
    name.split(['-', '_', '.'])
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase()
}

fn pyproject(content: &str, name: &str) -> Evidence {
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        return Evidence::Unknown;
    };
    let Some(tool) = document.as_table().and_then(|root| root.get("tool")) else {
        return Evidence::Default;
    };
    let Some(tool) = tool.as_table() else {
        return Evidence::Unknown;
    };
    // A section that is not a table is a shape this does not know.
    let section = |key: &str, moves: &dyn Fn(&Table<'_>) -> bool| {
        tool.get(key)
            .is_some_and(|section| section.as_table().is_none_or(moves))
    };
    let listed = |key: &str, list: &str, harmless: fn(&Table<'_>) -> bool| {
        section(key, &|section| {
            section
                .get(list)
                .is_some_and(|sources| lists_other(sources, harmless))
        })
    };

    let wanted = normalized(name);
    let bound = section("uv", &|uv| {
        uv.get("sources").is_some_and(|sources| {
            sources.as_table().is_none_or(|sources| {
                sources
                    .iter()
                    .any(|(key, _)| normalized(&key.name) == wanted)
            })
        })
    });
    let poetry = |source: &Table<'_>| {
        source.get("priority").and_then(Value::as_str) == Some("explicit") || has_public_url(source)
    };
    Evidence::rerouted_if(
        section("uv", &|uv| uv_table(uv, false, PublicUrlLogin::Reroutes))
            || bound
            || listed("poetry", "source", poetry)
            || listed("pdm", "source", has_public_url)
            || listed("rye", "sources", has_public_url)
            || section("hatch", &hatch_table)
            || section("pixi", &pixi_table),
    )
}

fn pipfile(content: &str) -> Evidence {
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        return Evidence::Unknown;
    };
    let public = |source: &Table<'_>| {
        source
            .get("url")
            .is_some_and(|url| all_public(url, PublicUrlLogin::Reroutes))
    };
    Evidence::rerouted_if(
        document
            .as_table()
            .and_then(|root| root.get("source"))
            .is_some_and(|sources| lists_other(sources, public)),
    )
}

/// The options a requirements file sets, and those of the files it includes.
fn requirements(path: &Path, content: &str) -> Evidence {
    walked(&mut PipIncludes::default(), path, content)
}

/// [`requirements`] for a file read along with others, each one judged once.
fn walked(files: &mut PipIncludes, path: &Path, content: &str) -> Evidence {
    files
        .walk(Some(path), content, &mut |source| {
            let evidence = match source {
                PipSource::Index(url) | PipSource::ExtraIndex(url) => {
                    Evidence::rerouted_if(!is_public_pypi_index(url))
                }
                PipSource::FindLinks | PipSource::NoIndex => Evidence::Rerouted,
                PipSource::UnknownOption | PipSource::UnreadInclude(_) => Evidence::Unknown,
            };
            (evidence != Evidence::Default).then_some(evidence)
        })
        .unwrap_or(Evidence::Default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pip_configuration_keys_are_read_with_continuations() {
        for config in [
            "[global]\nindex-url = https://r.example/simple",
            "[install]\nextra_index_url =\n    https://pypi.org/simple\n    https://r.example/simple",
            "[global]\ntimeout = 5\n  index-url = https://r.example/simple",
            "[global]\nno-index = true",
            "[global]\nfind-links = /srv/wheels",
            "[global]\rindex-url = https://r.example/simple\r",
            "[global]\rextra-index-url = https://r.example/simple\r",
        ] {
            assert_eq!(
                pip_config(
                    config,
                    None,
                    &mut Includes::default(),
                    false,
                    PublicUrlLogin::Reroutes,
                    &mut |_, _| { false }
                ),
                Evidence::Rerouted,
                "{config}"
            );
        }
        for config in [
            "[global]\nindex-url = https://pypi.org/simple/\ntimeout = 5",
            "[global]\nno-index = false",
            "# index-url = https://r.example/simple",
            "# comment\n; another\n\n[global] \ntimeout = 5",
        ] {
            assert_eq!(
                pip_config(
                    config,
                    None,
                    &mut Includes::default(),
                    false,
                    PublicUrlLogin::Reroutes,
                    &mut |_, _| { false }
                ),
                Evidence::Default,
                "{config}"
            );
        }
    }

    #[test]
    fn pip_configuration_that_pip_rejects_is_unknown() {
        for config in [
            "[global\nindex-url\n",
            "[global]\n[other\n",
            "index-url = https://pypi.org/simple\n[global]\n",
            "stray\n",
            "[global]\nindex-url\n    https://r.example/simple",
            "[global]\ntimeout = 5\nstray",
            "[global]\ntimeout = 5\n[global]\n",
            "[global]\ntimeout = 5\ntimeout = 6",
            "[global]\n[]",
            "\u{feff}[global]\ntimeout = 5",
        ] {
            assert_eq!(
                pip_config(
                    config,
                    None,
                    &mut Includes::default(),
                    false,
                    PublicUrlLogin::Reroutes,
                    &mut |_, _| { false }
                ),
                Evidence::Unknown,
                "{config:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_requirement_named_as_a_network_share_is_not_opened() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        std::fs::write(&file, "--no-index").unwrap();
        let config = format!("[global]\nrequirement = /{}", file.display());

        assert_eq!(
            pip_config(
                &config,
                None,
                &mut Includes::default(),
                false,
                PublicUrlLogin::Reroutes,
                &mut |_, _| { false }
            ),
            Evidence::Unknown
        );
    }

    #[test]
    fn requirement_options_name_other_sources() {
        let dir = tempfile::tempdir().unwrap();
        let path = &dir.path().join("requirements.txt");
        for content in [
            "--index-url https://r.example/simple\nx",
            "--index-url=https://r.example/simple",
            "-ihttps://r.example/simple",
            "--extra-index-url \\\n  https://r.example/simple",
            "--find-links ./wheels",
            "--no-index",
            "--pre --index-url https://r.example/simple",
            "\u{feff}--no-index",
            "--trusted-host x \"--index-url=https://r.example/simple\"",
            "# comment \\\n--no-index",
        ] {
            assert_eq!(requirements(path, content), Evidence::Rerouted, "{content}");
        }
        for content in [
            "--index-url https://pypi.org/simple\nrequests==2.0",
            "requests # --index-url https://r.example",
            "-r missing.txt",
        ] {
            assert_eq!(requirements(path, content), Evidence::Default, "{content}");
        }
        assert_eq!(
            requirements(path, "-r https://r.example/x"),
            Evidence::Unknown
        );
    }

    #[test]
    fn included_requirement_files_are_followed_once() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "-r b.txt").unwrap();
        std::fs::write(dir.path().join("b.txt"), "-r a.txt\n--no-index").unwrap();
        let path = dir.path().join("requirements.txt");

        assert_eq!(requirements(&path, "-r a.txt"), Evidence::Rerouted);
    }

    #[test]
    fn included_files_are_read_with_pip_quoting_rules() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "--no-index").unwrap();
        std::fs::write(dir.path().join("a b.txt"), "--no-index").unwrap();
        std::fs::write(dir.path().join("bom.txt"), "\u{feff}--no-index").unwrap();
        let path = dir.path().join("requirements.txt");

        for content in ["-r \"a.txt\"", "-r 'a.txt'", "-r a\\ b.txt", "-r bom.txt"] {
            assert_eq!(
                requirements(&path, content),
                Evidence::Rerouted,
                "{content}"
            );
        }
        assert_eq!(
            requirements(&path, "--index-url \"https://r.example"),
            Evidence::Unknown
        );
    }

    #[test]
    fn project_index_tables_are_read() {
        for manifest in [
            "[tool.uv]\nindex-url = \"https://r.example/simple\"",
            "[[tool.uv.index]]\nurl = \"https://r.example/simple\"",
            "[tool.uv.sources]\nMy_Pkg = { path = \"x\" }",
            "[[tool.pdm.source]]\nname = \"c\"\nurl = \"https://r.example/simple\"",
            "[[tool.poetry.source]]\nname = \"c\"\nurl = \"https://r.example/simple\"",
        ] {
            assert_eq!(
                pyproject(manifest, "my-pkg"),
                Evidence::Rerouted,
                "{manifest}"
            );
        }
        for manifest in [
            "[project]\nname = \"p\"",
            "[[tool.uv.index]]\nurl = \"https://r.example/simple\"\nexplicit = true",
            "[tool.uv.sources]\nother = { path = \"x\" }",
            "[[tool.poetry.source]]\nname = \"PyPI\"",
        ] {
            assert_eq!(
                pyproject(manifest, "my-pkg"),
                Evidence::Default,
                "{manifest}"
            );
        }
        assert_eq!(
            pipfile("[[source]]\nurl = \"https://r.example/simple\""),
            Evidence::Rerouted
        );
    }
}
