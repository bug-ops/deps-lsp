//! `PyPI`: the index settings of pip, uv, pipenv, PDM and Poetry.

use std::cell::RefCell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use deps_core::config_trust::{EnvPath, OperatorEnvVar, OperatorPath, may_exist};
use deps_core::fs_probe::{config_ancestors, lexically_normalize};
use deps_core::operator_routing::{
    IndexVariable, OperatorIndex, OperatorRoute, OperatorSetting, PIP_OPTIONS_NAMING_NO_SOURCE,
};
use toml_span::value::{Table, Value};

use super::follow::MAX_FILES;
use super::{
    ConfigFile, Evidence, Finding, Project, RoutingOracle, check_file, check_files, finding,
    is_public_url, read_config, variable, verdict,
};

const PUBLIC: [&str; 2] = ["https://pypi.org/simple", "https://pypi.python.org/simple"];

/// Variables holding one or more index URLs, space separated.
const INDEX_VARS: [&str; 9] = [
    "PIP_INDEX_URL",
    "PIP_PYPI_URL",
    "PIP_EXTRA_INDEX_URL",
    "UV_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "UV_INDEX",
    "UV_EXTRA_INDEX_URL",
    "PIPENV_PYPI_MIRROR",
    "PDM_PYPI_URL",
];

/// Variables naming requirements files read on every run, options included.
const INCLUDE_VARS: [&str; 3] = ["PIP_CONSTRAINT", "PIP_REQUIREMENT", "UV_CONSTRAINT"];

/// Most `-r` and `-c` files followed one from another.
const MAX_INCLUDE_DEPTH: usize = 8;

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
/// replace the public one, else away from the public registry.
pub(super) fn route(oracle: &RoutingOracle, dir: Option<&Path>) -> OperatorRoute {
    let Some((setting, _)) = operator(oracle, dir) else {
        return OperatorRoute::Default;
    };
    sole_index(oracle, dir).map_or(OperatorRoute::NotPublic(setting), OperatorRoute::Index)
}

/// The one index every supported setting names, when no other setting says anything. Anything
/// unreadable, unusable or in disagreement answers `None`.
fn sole_index(oracle: &RoutingOracle, dir: Option<&Path>) -> Option<OperatorIndex> {
    let mut declared = Vec::new();
    for variable in IndexVariable::ALL {
        let Some(value) = oracle.var(variable.name()).ok()? else {
            continue;
        };
        if value.split_whitespace().all(is_public_index) {
            continue;
        }
        declared.push(OperatorIndex::from_env(oracle.env.as_ref(), variable)?);
    }
    if scan(oracle, dir, &mut Scan::BesideIndex(&mut declared)).is_some() {
        return None;
    }
    let mut declared = declared.into_iter();
    let first = declared.next()?;
    declared
        .all(|other| other.same_url(&first))
        .then_some(first)
}

/// What a scan does with the settings that can name the one index.
enum Scan<'a> {
    /// Counts them like every other.
    Everything,
    /// Passes over the [`IndexVariable`]s, already read, and over a usable `[global]`
    /// `index-url` of the user's own pip configuration, which it collects.
    BesideIndex(&'a mut Vec<OperatorIndex>),
}

impl Scan<'_> {
    fn passes_over(&self, name: &str) -> bool {
        match self {
            Self::Everything => false,
            Self::BesideIndex(_) => IndexVariable::ALL
                .iter()
                .any(|variable| variable.name() == name),
        }
    }

    /// Takes the `[global]` `index-url` `value` of `file` as the index, `false` when it must
    /// count as a setting against the public registry.
    fn declare(&mut self, file: &PipFile, value: &str) -> bool {
        match (self, file) {
            (Self::BesideIndex(declared), PipFile::User(path)) => {
                OperatorIndex::from_pip_config(path, value)
                    .map(|index| declared.push(index))
                    .is_some()
            }
            (Self::Everything, _) | (Self::BesideIndex(_), PipFile::Other(_)) => false,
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
        Evidence::rerouted_if(value.split_whitespace().any(|url| !is_public_index(url)))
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
    seen: HashSet<PathBuf>,
}

impl Includes {
    /// A requirements file read on every run. A relative one depends on where the tool is
    /// started, so every file of that name from the project upwards counts; a URL, a path below
    /// a home directory, or a file found nowhere, absolute or not, cannot be judged. So do more
    /// names than any real configuration holds.
    fn judge(&mut self, target: &str, dir: Option<&Path>) -> Evidence {
        self.named += 1;
        if self.named > MAX_FILES || target.contains("://") || target.starts_with('~') {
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
            if !self.seen.insert(path.clone()) {
                return Evidence::Default;
            }
            check_file(path, |content| {
                requirement_options(path, content, &mut self.seen, 0)
            })
        }))
    }
}

/// The user's and the machine's pip, uv and PDM configuration, and `uv.toml` and `pdm.toml`
/// above the project.
fn configuration(
    oracle: &RoutingOracle,
    dir: Option<&Path>,
    includes: &RefCell<Includes>,
    mode: &mut Scan<'_>,
) -> Finding {
    let pip = pip_files(oracle, dir).map_or_else(
        |unknown| unknown,
        |files| {
            Evidence::first(files.iter().map(|file| {
                check_file(file.path(), |content| {
                    pip_config(content, dir, &mut includes.borrow_mut(), &mut |value| {
                        mode.declare(file, value)
                    })
                })
            }))
        },
    );
    let judged = |setting: OperatorSetting,
                  files: Result<Vec<PathBuf>, Evidence>,
                  check: &dyn Fn(&str) -> Evidence| {
        let evidence = files.map_or_else(|unknown| unknown, |files| check_files(files, check));
        finding(setting, evidence)
    };
    finding(OperatorSetting::PipConfig, pip)
        .or_else(|| judged(OperatorSetting::UvConfig, uv_files(oracle, dir), &uv_config))
        .or_else(|| {
            judged(
                OperatorSetting::PdmConfig,
                pdm_files(oracle, dir),
                &pdm_config,
            )
        })
}

/// The directories from the project upwards, none without a project.
fn above(dir: Option<&Path>) -> impl Iterator<Item = &Path> {
    dir.into_iter().flat_map(config_ancestors)
}

fn pdm_files(oracle: &RoutingOracle, dir: Option<&Path>) -> Result<Vec<PathBuf>, Evidence> {
    let config = |dir: PathBuf| dir.join("pdm").join("config.toml");
    let mut files: Vec<PathBuf> = above(dir)
        .flat_map(|dir| ["pdm.toml", ".pdm.toml"].map(|name| dir.join(name)))
        .collect();
    files.push(oracle.system("etc/xdg/pdm/config.toml"));
    files.push(oracle.system("Library/Application Support/pdm/config.toml"));
    files.extend(config_dirs(oracle)?.map(config));
    files.extend(oracle.config_home()?.map(config));
    files.extend(
        [
            "Library/Application Support/pdm/config.toml",
            ".pdm/config.toml",
        ]
        .into_iter()
        .filter_map(|file| oracle.in_home(file)),
    );
    files.extend(
        oracle
            .var_path("LOCALAPPDATA")?
            .map(|dir| config(dir.join("pdm"))),
    );
    files.extend(oracle.var_path("PDM_CONFIG_FILE")?);
    Ok(files)
}

/// Whether any `url` in `table` or below is not the public index.
fn names_other_url(table: &Table<'_>) -> bool {
    table.iter().any(|(key, value)| {
        if key.name == "url" {
            !value.as_str().is_some_and(is_public_index)
        } else {
            value.as_table().is_some_and(names_other_url)
        }
    })
}

/// The `[pypi]` table of a PDM configuration, which holds the index and any extra sources.
fn pdm_config(content: &str) -> Evidence {
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        return Evidence::Unknown;
    };
    let pypi = document.as_table().and_then(|root| root.get("pypi"));
    Evidence::rerouted_if(pypi.is_some_and(|pypi| pypi.as_table().is_none_or(names_other_url)))
}

/// A configuration file pip reads.
enum PipFile {
    /// The invoking user's own, whose index can be used.
    User(OperatorPath),
    /// The machine's, the environment's or one a variable names.
    Other(PathBuf),
}

impl PipFile {
    fn path(&self) -> &Path {
        match self {
            Self::User(path) => path.as_path(),
            Self::Other(path) => path,
        }
    }
}

fn pip_files(oracle: &RoutingOracle, dir: Option<&Path>) -> Result<Vec<PipFile>, Evidence> {
    let mut files: Vec<PipFile> = [
        "etc/pip.conf",
        "etc/xdg/pip/pip.conf",
        "Library/Application Support/pip/pip.conf",
        "ProgramData/pip/pip.ini",
    ]
    .map(|file| PipFile::Other(oracle.system(file)))
    .into();
    files.extend(config_dirs(oracle)?.map(|dir| PipFile::Other(dir.join("pip").join("pip.conf"))));
    files.extend(user_pip_files(oracle)?.into_iter().map(PipFile::User));
    let environments = oracle
        .var_path("VIRTUAL_ENV")?
        .into_iter()
        .chain(above(dir).map(|dir| dir.join(".venv")));
    files.extend(
        environments
            .flat_map(|venv| ["pip.conf", "pip.ini"].map(|name| PipFile::Other(venv.join(name)))),
    );
    // The null device turns pip's configuration files off; reading the others only adds caution.
    if let Some(named) = oracle.var("PIP_CONFIG_FILE")?
        && !named.eq_ignore_ascii_case("nul")
        && named != "/dev/null"
    {
        files.extend(oracle.var_path("PIP_CONFIG_FILE")?.map(PipFile::Other));
    }
    Ok(files)
}

/// The invoking user's own pip configuration files.
fn user_pip_files(oracle: &RoutingOracle) -> Result<Vec<OperatorPath>, Evidence> {
    let home = oracle.home.as_ref();
    let directory = |var| match OperatorPath::from_env(oracle.env.as_ref(), var) {
        EnvPath::Path(path) => Ok(Some(path)),
        EnvPath::Unset => Ok(None),
        EnvPath::Ignored => Err(Evidence::Unknown),
    };
    let mut files = Vec::new();
    if let Some(config) =
        directory(OperatorEnvVar::XdgConfigHome)?.or_else(|| home.map(|home| home.join(".config")))
    {
        files.push(config.join("pip").join("pip.conf"));
    }
    if let Some(home) = home {
        files.extend(
            [
                ".pip/pip.conf",
                "Library/Application Support/pip/pip.conf",
                "pip/pip.ini",
            ]
            .map(|file| home.join(file)),
        );
    }
    // ASSUMPTION: `%APPDATA%` is user-level, being where pip reads it on Windows.
    if let Some(app_data) = directory(OperatorEnvVar::AppData)? {
        files.push(app_data.join("pip").join("pip.ini"));
    }
    Ok(files)
}

fn uv_files(oracle: &RoutingOracle, dir: Option<&Path>) -> Result<Vec<PathBuf>, Evidence> {
    let uv_toml = |dir: PathBuf| dir.join("uv").join("uv.toml");
    let mut files: Vec<PathBuf> = above(dir).map(|dir| dir.join("uv.toml")).collect();
    files.push(oracle.system("etc/uv/uv.toml"));
    files.extend(config_dirs(oracle)?.map(uv_toml));
    files.extend(oracle.config_home()?.map(uv_toml));
    files.extend(oracle.var_path("APPDATA")?.map(uv_toml));
    files.extend(oracle.var_path("UV_CONFIG_FILE")?);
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
fn manifests(project: &Project<'_>) -> Evidence {
    let named = project
        .manifests
        .iter()
        .map(|manifest| match manifest.file_name() {
            "pyproject.toml" => pyproject(&manifest.content, project.name),
            "Pipfile" => pipfile(&manifest.content),
            _ => requirements(&manifest.path, &manifest.content),
        });
    let parents = config_ancestors(&project.dir).map(|dir| dir.join("pyproject.toml"));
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

/// Whether `value`, optionally written `name=url` as uv allows, is the public index.
fn is_public_index(value: &str) -> bool {
    let url = match value.split_once('=') {
        Some((name, url)) if !name.contains(':') => url,
        _ => value,
    };
    is_public_url(url, &PUBLIC)
}

/// Reads a `pip.conf`: INI keys of any section, with indented continuation lines. `declare`
/// takes a `[global]` `index-url` naming another index and says whether it is used as the
/// index; one it refuses counts like every other key.
fn pip_config(
    content: &str,
    dir: Option<&Path>,
    includes: &mut Includes,
    declare: &mut dyn FnMut(&str) -> bool,
) -> Evidence {
    const KEYS: [&str; 7] = [
        "constraint",
        "requirement",
        "index-url",
        "pypi-url",
        "extra-index-url",
        "find-links",
        "no-index",
    ];
    let mut current: Option<&str> = None;
    let mut in_global = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(['#', ';']) {
            continue;
        }
        if trimmed.starts_with('[') {
            current = None;
            in_global = line.trim_end() == "[global]";
            continue;
        }
        let assignment = trimmed.split_once(['=', ':']).and_then(|(key, value)| {
            let key = key.trim().trim_start_matches('-').replace('_', "-");
            let known = KEYS.into_iter().find(|k| k.eq_ignore_ascii_case(&key));
            // An indented line is a continuation, unless it assigns a key read here.
            (known.is_some() || !line.starts_with(char::is_whitespace))
                .then(|| (known, value.trim()))
        });
        let value = match assignment {
            Some((key, value)) => {
                current = key;
                value
            }
            None => trimmed,
        };
        let found = match current {
            Some("index-url") if in_global && !value.split_whitespace().all(is_public_index) => {
                Evidence::rerouted_if(!declare(value))
            }
            Some("index-url" | "pypi-url" | "extra-index-url") => {
                Evidence::rerouted_if(value.split_whitespace().any(|url| !is_public_index(url)))
            }
            Some("constraint" | "requirement") => Evidence::first(
                value
                    .split_whitespace()
                    .map(|file| includes.judge(file, dir)),
            ),
            Some("find-links") => Evidence::rerouted_if(!value.is_empty()),
            Some("no-index") => Evidence::rerouted_if(!value.is_empty() && is_truthy(value)),
            _ => Evidence::Default,
        };
        if found != Evidence::Default {
            return found;
        }
    }
    Evidence::Default
}

/// Whether an index value, or every one of a list, is the public index.
fn all_public(value: &Value<'_>) -> bool {
    let public = |value: &Value<'_>| value.as_str().is_some_and(is_public_index);
    match value.as_array() {
        Some(values) => values.iter().all(public),
        None => public(value),
    }
}

/// Whether the `keys` naming indexes, `no-index` or `find-links` of `table` leave `PyPI`.
fn moves_index(table: &Table<'_>, keys: [&str; 2]) -> bool {
    keys.into_iter()
        .any(|key| table.get(key).is_some_and(|value| !all_public(value)))
        || table.get("no-index").and_then(Value::as_bool) == Some(true)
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
        .is_none_or(|url| url.as_str().is_some_and(is_public_index))
}

/// Whether the variables a Hatch environment sets name another index.
fn hatch_table(hatch: &Table<'_>) -> bool {
    let moved = |variables: &Table<'_>| {
        variables.iter().any(|(name, value)| {
            INDEX_VARS.contains(&name.name.as_ref())
                && value
                    .as_str()
                    .is_none_or(|urls| urls.split_whitespace().any(|url| !is_public_index(url)))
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

/// The index keys of a `uv.toml`, or of `[tool.uv]`.
fn uv_table(uv: &Table<'_>) -> bool {
    const KEYS: [&str; 2] = ["index-url", "extra-index-url"];
    // An explicit index serves only the packages bound to it by name.
    let harmless = |index: &Table<'_>| {
        index.get("explicit").and_then(Value::as_bool) == Some(true)
            || index.get("url").is_some_and(all_public)
    };
    moves_index(uv, KEYS)
        || uv
            .get("index")
            .is_some_and(|indexes| lists_other(indexes, harmless))
        || uv
            .get("pip")
            .is_some_and(|pip| pip.as_table().is_none_or(|pip| moves_index(pip, KEYS)))
}

/// The `pypi-options` of the project or of any of its pixi features.
fn pixi_table(pixi: &Table<'_>) -> bool {
    pixi.iter().any(|(key, value)| {
        if key.name == "pypi-options" {
            value
                .as_table()
                .is_none_or(|options| moves_index(options, ["index-url", "extra-index-urls"]))
        } else {
            value.as_table().is_some_and(pixi_table)
        }
    })
}

fn uv_config(content: &str) -> Evidence {
    let Ok(document) = deps_core::parse_toml_checked(content) else {
        return Evidence::Unknown;
    };
    Evidence::rerouted_if(document.as_table().is_some_and(uv_table))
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
        section("uv", &uv_table)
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
    let public = |source: &Table<'_>| source.get("url").is_some_and(all_public);
    Evidence::rerouted_if(
        document
            .as_table()
            .and_then(|root| root.get("source"))
            .is_some_and(|sources| lists_other(sources, public)),
    )
}

/// The options a requirements file sets, and those of the files it includes.
fn requirements(path: &Path, content: &str) -> Evidence {
    let mut seen = HashSet::from([path.to_path_buf()]);
    requirement_options(path, content, &mut seen, 0)
}

fn requirement_options(
    path: &Path,
    content: &str,
    seen: &mut HashSet<PathBuf>,
    depth: usize,
) -> Evidence {
    let joined = content.replace("\\\r\n", " ").replace("\\\n", " ");
    for line in joined.lines() {
        let line = line.trim();
        if !line.starts_with('-') {
            continue;
        }
        let mut tokens = line.split_whitespace().take_while(|t| !t.starts_with('#'));
        while let Some(token) = tokens.next() {
            let (option, inline) = split_option(token);
            let mut value = || inline.or_else(|| tokens.next()).unwrap_or_default();
            let found = match option {
                "-i" | "--index-url" | "--extra-index-url" => {
                    Evidence::rerouted_if(!is_public_index(value()))
                }
                "-f" | "--find-links" | "--no-index" => Evidence::Rerouted,
                "-r" | "--requirement" | "-c" | "--constraint" => {
                    include(path, value(), seen, depth)
                }
                // pip also takes abbreviations such as `--index`, so an unknown option is not
                // assumed to be harmless.
                other
                    if other.starts_with('-') && !PIP_OPTIONS_NAMING_NO_SOURCE.contains(&other) =>
                {
                    Evidence::Unknown
                }
                _ => Evidence::Default,
            };
            if found != Evidence::Default {
                return found;
            }
        }
    }
    Evidence::Default
}

/// An option and the value written against it, as in `--index-url=x` or `-ix`.
fn split_option(token: &str) -> (&str, Option<&str>) {
    if token.starts_with("--") {
        return token
            .split_once('=')
            .map_or((token, None), |(option, value)| (option, Some(value)));
    }
    match token.split_at_checked(2) {
        Some((option, value)) if !value.is_empty() => (option, Some(value)),
        _ => (token, None),
    }
}

fn include(from: &Path, target: &str, seen: &mut HashSet<PathBuf>, depth: usize) -> Evidence {
    // A remote or variable-named file is not read, and it can set an index.
    if target.contains("://") || target.contains('$') || depth >= MAX_INCLUDE_DEPTH {
        return Evidence::Unknown;
    }
    let Some(path) = from
        .parent()
        .and_then(|dir| lexically_normalize(&dir.join(target)))
    else {
        return Evidence::Unknown;
    };
    if !seen.insert(path.clone()) {
        return Evidence::Default;
    }
    if seen.len() > MAX_FILES {
        return Evidence::Unknown;
    }
    match read_config(&path) {
        ConfigFile::Missing => Evidence::Default,
        ConfigFile::Unreadable => Evidence::Unknown,
        ConfigFile::Text(content) => requirement_options(&path, &content, seen, depth + 1),
    }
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
        ] {
            assert_eq!(
                pip_config(config, None, &mut Includes::default(), &mut |_| false),
                Evidence::Rerouted,
                "{config}"
            );
        }
        for config in [
            "[global]\nindex-url = https://pypi.org/simple/\ntimeout = 5",
            "[global]\nno-index = false",
            "# index-url = https://r.example/simple",
        ] {
            assert_eq!(
                pip_config(config, None, &mut Includes::default(), &mut |_| false),
                Evidence::Default,
                "{config}"
            );
        }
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
