//! What the index settings of pip, uv, PDM and Pipenv amount to: one index in the place of the
//! public one, or a search of several (#2667).

use deps_core::fs_probe::{ConfigFile, read_config};
use deps_core::operator_routing::{
    AuthenticatePolicy, ExtraEntry, ExtraIndexVariable, IndexFile, IndexVariable, OperatorIndex,
    OperatorRoute, PublicIndex, SearchOrder, is_public_pypi_index_ignoring_login,
};
use toml_span::value::{Table, Value};

use super::logins::{Declaration, Tool, ToolSettings};
use super::{ConfigSource, Level, RoutingOracle, above};

/// Where an extra index was named, in rising precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Origin {
    File(Level),
    Variable,
}

/// One entry of a list of extra indexes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Extra {
    Public,
    Index(Box<OperatorIndex>),
    /// Named by a file that is not the operator's, or not a URL an index may have.
    Unusable,
}

/// The extra indexes one variable or file lists.
#[derive(Debug)]
struct ExtraList {
    origin: Origin,
    entries: Vec<Extra>,
}

/// The settings of one tool cannot be followed, so its packages stay unresolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Unfollowable;

/// How a tool combines the lists of extra indexes it finds.
#[derive(Debug, Clone, Copy)]
enum Lists {
    /// Only those of the highest precedence that sets one count, as pip reads a key.
    HighestOnly,
    /// All of them, the higher precedence first.
    Concatenated,
}

/// What one tool's settings name.
#[derive(Debug, Default)]
struct ToolIndexes {
    /// Indexes named in the place of the public one, which have to agree.
    defaults: Vec<OperatorIndex>,
    /// `UV_INDEX` and `[[index]]`, which uv asks before its plain extra URLs.
    named: Vec<ExtraList>,
    urls: Vec<ExtraList>,
    /// A setting that changes how several indexes are read.
    search_unfollowable: bool,
}

impl ToolIndexes {
    /// The route these settings amount to, `None` when they name no index.
    fn route(
        self,
        order: SearchOrder,
        lists: Lists,
    ) -> Result<Option<OperatorRoute>, Unfollowable> {
        // ASSUMPTION: default indexes that disagree are not ranked by level, unlike the extra
        // ones, which keeps what a single index did before.
        let mut defaults = self.defaults.into_iter();
        let mut default = defaults.next();
        if let Some(default) = &mut default
            && !defaults.all(|other| default.merge(&other))
        {
            return Err(Unfollowable);
        }
        let mut listed = combined(self.named, lists)?;
        listed.extend(combined(self.urls, lists)?);
        let mut public_listed = false;
        let mut members = Vec::new();
        for extra in listed {
            match extra {
                Extra::Unusable => return Err(Unfollowable),
                Extra::Public => public_listed = true,
                Extra::Index(index) => {
                    // A search asks the public index last, so it cannot come before another.
                    if public_listed && order == SearchOrder::FirstWithPackage {
                        return Err(Unfollowable);
                    }
                    members.push(*index);
                }
            }
        }
        if members.is_empty() && !public_listed {
            return Ok(default.map(OperatorRoute::Index));
        }
        let public = match &default {
            None if members.is_empty() => return Ok(None),
            None => PublicIndex::Member,
            Some(_) if public_listed => match order {
                SearchOrder::FirstWithPackage => return Err(Unfollowable),
                SearchOrder::BestOfAll => PublicIndex::Member,
            },
            Some(_) => PublicIndex::Absent,
        };
        match order {
            SearchOrder::BestOfAll => members.splice(0..0, default).for_each(drop),
            SearchOrder::FirstWithPackage => members.extend(default),
        }
        let route = OperatorRoute::of_indexes(members, order, public).ok_or(Unfollowable)?;
        match &route {
            OperatorRoute::Search(_) if self.search_unfollowable => Err(Unfollowable),
            OperatorRoute::Default
            | OperatorRoute::NotPublic(_)
            | OperatorRoute::Index(_)
            | OperatorRoute::Search(_) => Ok(Some(route)),
        }
    }
}

/// The entries of `found` as a tool combining `lists` reads them.
fn combined(mut found: Vec<ExtraList>, lists: Lists) -> Result<Vec<Extra>, Unfollowable> {
    found.sort_by_key(|list| std::cmp::Reverse(list.origin));
    if matches!(lists, Lists::HighestOnly) {
        let mut found = found.into_iter();
        let Some(highest) = found.next() else {
            return Ok(Vec::new());
        };
        // Which of two files of one level wins is not followed.
        let disagree =
            found.any(|list| list.origin == highest.origin && list.entries != highest.entries);
        return if disagree {
            Err(Unfollowable)
        } else {
            Ok(highest.entries)
        };
    }
    Ok(found.into_iter().flat_map(|list| list.entries).collect())
}

/// The index settings of the operator's tools, as a scan finds them.
#[derive(Debug)]
pub(super) struct Collected {
    settings: ToolSettings,
    pip: ToolIndexes,
    uv: ToolIndexes,
    pdm: ToolIndexes,
    pipenv: ToolIndexes,
    /// The stored indexes of PDM by name, kept back while a file may turn them off.
    pdm_stored: Vec<(String, Extra)>,
    pdm_ignores_stored: Option<bool>,
}

impl Collected {
    pub(super) fn new(oracle: &RoutingOracle, dir: Option<&std::path::Path>) -> Self {
        Self {
            settings: ToolSettings::read(oracle, dir),
            pip: ToolIndexes::default(),
            uv: ToolIndexes::default(),
            pdm: ToolIndexes::default(),
            pipenv: ToolIndexes::default(),
            pdm_stored: Vec::new(),
            pdm_ignores_stored: None,
        }
    }

    const fn tool(&mut self, tool: Tool) -> &mut ToolIndexes {
        match tool {
            Tool::Pip => &mut self.pip,
            Tool::Uv => &mut self.uv,
            Tool::Pdm => &mut self.pdm,
            Tool::Pipenv => &mut self.pipenv,
        }
    }

    /// Reads the variables and project settings, `None` when one cannot be followed.
    pub(super) fn environment(
        &mut self,
        oracle: &RoutingOracle,
        dir: Option<&std::path::Path>,
    ) -> Option<()> {
        for variable in IndexVariable::PYPI {
            let Some(value) = oracle.var(variable.name()).ok()? else {
                continue;
            };
            if value
                .split_whitespace()
                .all(|url| oracle.public_url_login.is_public(url))
            {
                continue;
            }
            let index = OperatorIndex::from_env(oracle.env.as_ref(), variable)?;
            // uv writes a named index as `name=url`.
            let name = match variable {
                IndexVariable::UvDefaultIndex => value
                    .split_once('=')
                    .map(|(name, _)| name)
                    .filter(|name| !name.contains(':')),
                IndexVariable::PipIndexUrl
                | IndexVariable::UvIndexUrl
                | IndexVariable::PdmPypiUrl
                | IndexVariable::PipenvPypiMirror
                | IndexVariable::PubHostedUrl
                | IndexVariable::MavenRepoCentral
                | IndexVariable::GradleMirror => None,
            };
            let declared = Declaration {
                name,
                ..Declaration::default()
            };
            self.default_index(oracle, Tool::of_variable(variable)?, None, declared, index);
        }
        for variable in ExtraIndexVariable::ALL {
            let entries = OperatorIndex::from_env_list(oracle.env.as_ref(), variable)?;
            self.variable_extras(oracle, variable, entries);
        }
        self.strategy_variables(oracle);
        self.project_settings(dir);
        Some(())
    }

    /// Takes `index` as one `tool` reads in the place of the public one.
    pub(super) fn default_index(
        &mut self,
        oracle: &RoutingOracle,
        tool: Tool,
        file: Option<&ConfigSource>,
        declared: Declaration<'_>,
        index: OperatorIndex,
    ) {
        let index = self.settings.attach(oracle, tool, file, declared, index);
        self.tool(tool).defaults.push(index);
    }

    fn variable_extras(
        &mut self,
        oracle: &RoutingOracle,
        variable: ExtraIndexVariable,
        entries: Vec<ExtraEntry>,
    ) {
        if entries.is_empty() {
            return;
        }
        let tool = match variable {
            ExtraIndexVariable::PipExtraIndexUrl => Tool::Pip,
            ExtraIndexVariable::UvIndex | ExtraIndexVariable::UvExtraIndexUrl => Tool::Uv,
        };
        let entries = entries
            .into_iter()
            .map(|entry| match entry {
                ExtraEntry::Public => Extra::Public,
                ExtraEntry::Index { name, index } => {
                    let declared = Declaration {
                        name: name.as_deref(),
                        ..Declaration::default()
                    };
                    let index = self.settings.attach(oracle, tool, None, declared, *index);
                    Extra::Index(Box::new(index))
                }
            })
            .collect();
        let list = ExtraList {
            origin: Origin::Variable,
            entries,
        };
        match variable {
            ExtraIndexVariable::UvIndex => self.tool(tool).named.push(list),
            ExtraIndexVariable::PipExtraIndexUrl | ExtraIndexVariable::UvExtraIndexUrl => {
                self.tool(tool).urls.push(list);
            }
        }
    }

    /// An entry of a list of extra indexes in the file `source`. A file that is not the
    /// operator's cannot add the public index to a search, so its public entries are `None`.
    fn entry(
        &self,
        oracle: &RoutingOracle,
        source: &ConfigSource,
        kind: IndexFile,
        declared: Declaration<'_>,
    ) -> Option<Extra> {
        // A login written in the public index's URL does not make an extra one another index.
        if is_public_pypi_index_ignoring_login(declared.url) {
            // ASSUMPTION: a project file may narrow where names go, never widen it.
            return match source {
                ConfigSource::Usable(..) => Some(Extra::Public),
                ConfigSource::Other(_) => None,
            };
        }
        Some(
            match (Tool::of_file(kind), source.index(kind, declared.url)) {
                (Some(tool), Some(index)) => Extra::Index(Box::new(self.settings.attach(
                    oracle,
                    tool,
                    Some(source),
                    declared,
                    index,
                ))),
                (Some(_) | None, _) => Extra::Unusable,
            },
        )
    }

    /// The `extra-index-url` values of one `pip.conf`.
    pub(super) fn pip_file(
        &mut self,
        oracle: &RoutingOracle,
        source: &ConfigSource,
        level: Level,
        urls: &[String],
    ) {
        let entries: Vec<Extra> = urls
            .iter()
            .filter_map(|url| {
                let declared = Declaration {
                    url,
                    ..Declaration::default()
                };
                self.entry(oracle, source, IndexFile::PipConfig, declared)
            })
            .collect();
        if !entries.is_empty() {
            self.pip.urls.push(ExtraList {
                origin: Origin::File(level),
                entries,
            });
        }
    }

    /// The indexes of one `uv.toml`, `false` when it names a default one that cannot be used.
    pub(super) fn uv_file(
        &mut self,
        oracle: &RoutingOracle,
        source: &ConfigSource,
        level: Level,
        default_overridden: bool,
        entries: Vec<UvEntry<'_>>,
    ) -> bool {
        let mut named = Vec::new();
        let mut urls = Vec::new();
        for UvEntry { role, declared } in entries {
            match role {
                UvRole::Default => {
                    if default_overridden || oracle.public_url_login.is_public(declared.url) {
                        continue;
                    }
                    let Some(index) = source.index(IndexFile::UvConfig, declared.url) else {
                        return false;
                    };
                    self.default_index(oracle, Tool::Uv, Some(source), declared, index);
                }
                UvRole::Named => {
                    named.extend(self.entry(oracle, source, IndexFile::UvConfig, declared));
                }
                UvRole::Url => {
                    urls.extend(self.entry(oracle, source, IndexFile::UvConfig, declared));
                }
            }
        }
        let origin = Origin::File(level);
        for (list, entries) in [(&mut self.uv.named, named), (&mut self.uv.urls, urls)] {
            if !entries.is_empty() {
                list.push(ExtraList { origin, entries });
            }
        }
        true
    }

    /// The indexes of one PDM configuration, `false` when it names a default one that cannot be
    /// used.
    pub(super) fn pdm_file(
        &mut self,
        oracle: &RoutingOracle,
        source: &ConfigSource,
        entries: PdmEntries<'_>,
    ) -> bool {
        if let Some(declared) = entries.default
            && !oracle.public_url_login.is_public(declared.url)
        {
            let Some(index) = source.index(IndexFile::PdmConfig, declared.url) else {
                return false;
            };
            self.default_index(oracle, Tool::Pdm, Some(source), declared, index);
        }
        for (name, declared) in entries.stored {
            let Some(mut entry) = self.entry(oracle, source, IndexFile::PdmConfig, declared) else {
                continue;
            };
            if let (Extra::Index(found), Some((_, Extra::Index(held)))) = (
                &entry,
                self.pdm_stored.iter().find(|(held, _)| held == name),
            ) && found.expose_url() != held.expose_url()
            {
                // Which file's index of one name PDM takes is not followed.
                entry = Extra::Unusable;
            }
            self.pdm_stored.push((name.to_owned(), entry));
        }
        // Only the operator's own files may turn stored indexes off.
        if let (Some(ignores), ConfigSource::Usable(..)) = (entries.ignore_stored, source) {
            self.pdm_ignores_stored = Some(self.pdm_ignores_stored.unwrap_or(true) && ignores);
        }
        true
    }

    pub(super) fn uv_strategy(&mut self, strategy: Option<&str>) {
        if strategy != Some("first-index") {
            self.uv.search_unfollowable = true;
        }
    }

    fn strategy_variables(&mut self, oracle: &RoutingOracle) {
        match oracle.var("UV_INDEX_STRATEGY") {
            Ok(None) => {}
            Ok(Some(value)) => self.uv_strategy(Some(value.trim())),
            Err(_) => self.uv_strategy(None),
        }
        if !oracle
            .env
            .var_names_with_prefix("UV_PROXY_INDEX")
            .is_empty()
        {
            self.uv.search_unfollowable = true;
        }
    }

    /// What a `pyproject.toml` above the project says about reading several indexes.
    fn project_settings(&mut self, dir: Option<&std::path::Path>) {
        for path in above(dir).map(|dir| dir.join("pyproject.toml")) {
            let content = match read_config(&path) {
                ConfigFile::Missing => continue,
                ConfigFile::Unreadable => {
                    self.uv.search_unfollowable = true;
                    self.pdm.search_unfollowable = true;
                    continue;
                }
                ConfigFile::Text(content) => content,
            };
            let Ok(document) = deps_core::parse_toml_checked(&content) else {
                continue;
            };
            let tool = document
                .as_table()
                .and_then(|root| root.get("tool"))
                .and_then(Value::as_table);
            let section = |name: &str| tool?.get(name).and_then(Value::as_table);
            if let Some(strategy) = section("uv").and_then(|uv| uv.get("index-strategy")) {
                self.uv_strategy(strategy.as_str());
            }
            let ordered = section("pdm")
                .and_then(|pdm| pdm.get("resolution"))
                .and_then(Value::as_table)
                .and_then(|resolution| resolution.get("respect-source-order"))
                .and_then(Value::as_bool);
            if ordered == Some(true) {
                self.pdm.search_unfollowable = true;
            }
        }
    }

    /// The one route every tool that says anything agrees on, `None` when there is none.
    pub(super) fn route(mut self) -> Option<OperatorRoute> {
        // PDM then reads no index of its configuration, `pypi.url` included, and what it asks
        // instead is not followed.
        // ASSUMPTION: `PDM_PYPI_URL` sets that key, so it counts like the file's.
        if self.pdm_ignores_stored == Some(true)
            && !(self.pdm.defaults.is_empty() && self.pdm_stored.is_empty())
        {
            return None;
        }
        if !self.pdm_stored.is_empty() {
            let entries = self
                .pdm_stored
                .into_iter()
                .map(|(_, entry)| entry)
                .collect();
            self.pdm.urls.push(ExtraList {
                origin: Origin::Variable,
                entries,
            });
        }
        let routes = [
            self.pip.route(SearchOrder::BestOfAll, Lists::HighestOnly),
            self.uv
                .route(SearchOrder::FirstWithPackage, Lists::Concatenated),
            self.pdm.route(SearchOrder::BestOfAll, Lists::Concatenated),
            self.pipenv
                .route(SearchOrder::BestOfAll, Lists::Concatenated),
        ];
        let mut agreed: Option<OperatorRoute> = None;
        for route in routes {
            let Some(route) = route.ok()? else {
                continue;
            };
            match &mut agreed {
                None => agreed = Some(route),
                Some(held) => {
                    if !merges(held, &route) {
                        return None;
                    }
                }
            }
        }
        agreed
    }
}

/// Adds the reach of `other` when two tools' routes are one, and says whether they are.
fn merges(held: &mut OperatorRoute, other: &OperatorRoute) -> bool {
    use OperatorRoute::{Default, Index, NotPublic, Search};
    match (held, other) {
        (Index(held), Index(found)) => held.merge(found),
        (Search(held), Search(found)) => held.merge(found),
        (Default | NotPublic(_), _)
        | (Index(_), Default | NotPublic(_) | Search(_))
        | (Search(_), Default | NotPublic(_) | Index(_)) => false,
    }
}

/// The place an index of a `uv.toml` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UvRole {
    Default,
    /// An `[[index]]` beside the default one.
    Named,
    /// An `extra-index-url`.
    Url,
}

/// One index a `uv.toml` names.
#[derive(Clone, Copy)]
pub(super) struct UvEntry<'a> {
    role: UvRole,
    declared: Declaration<'a>,
}

/// The indexes of a `uv.toml`, `None` when it says anything about them that is not followed.
pub(super) fn uv_entries<'a>(uv: &'a Table<'_>) -> Option<Vec<UvEntry<'a>>> {
    if ["find-links", "no-index", "pip"]
        .iter()
        .any(|key| uv.get(*key).is_some())
    {
        return None;
    }
    let plain = |role, url| UvEntry {
        role,
        declared: Declaration {
            url,
            ..Declaration::default()
        },
    };
    let mut entries = Vec::new();
    if let Some(url) = uv.get("index-url") {
        entries.push(plain(UvRole::Default, url.as_str()?));
    }
    if let Some(urls) = uv.get("extra-index-url") {
        for url in urls.as_array()? {
            entries.push(plain(UvRole::Url, url.as_str()?));
        }
    }
    let Some(indexes) = uv.get("index") else {
        return Some(entries);
    };
    for index in indexes.as_array()? {
        let index = index.as_table()?;
        // An explicit index serves only the packages bound to it by name.
        if index.get("explicit").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        entries.push(uv_index_entry(index)?);
    }
    Some(entries)
}

/// One `[[index]]` that is not explicit, `None` with a key or value that is not followed.
fn uv_index_entry<'a>(index: &'a Table<'_>) -> Option<UvEntry<'a>> {
    const KEYS: [&str; 8] = [
        "name",
        "url",
        "default",
        "explicit",
        "authenticate",
        "publish-url",
        "cache-control",
        "format",
    ];
    if !index.keys().all(|key| KEYS.contains(&key.name.as_ref())) {
        return None;
    }
    if index
        .get("format")
        .is_some_and(|format| format.as_str() != Some("simple"))
    {
        return None;
    }
    let authenticate = match index.get("authenticate").map(Value::as_str) {
        None | Some(Some("auto")) => AuthenticatePolicy::Auto,
        Some(Some("always")) => AuthenticatePolicy::Always,
        Some(Some("never")) => AuthenticatePolicy::Never,
        Some(_) => return None,
    };
    let role = if index.get("default").and_then(Value::as_bool) == Some(true) {
        UvRole::Default
    } else {
        UvRole::Named
    };
    Some(UvEntry {
        role,
        declared: Declaration {
            url: index.get("url").and_then(Value::as_str)?,
            name: index.get("name").and_then(Value::as_str),
            authenticate,
            ..Declaration::default()
        },
    })
}

/// The indexes of the `[pypi]` table of a PDM configuration.
#[derive(Default)]
pub(super) struct PdmEntries<'a> {
    /// `pypi.url`.
    default: Option<Declaration<'a>>,
    /// The `pypi.<name>` indexes.
    stored: Vec<(&'a str, Declaration<'a>)>,
    /// `pypi.ignore_stored_index`.
    ignore_stored: Option<bool>,
}

/// [`PdmEntries`] of `pypi`, `None` when it sets anything that is not followed.
pub(super) fn pdm_entries<'a>(pypi: &'a Table<'_>) -> Option<PdmEntries<'a>> {
    let mut entries = PdmEntries::default();
    for (key, value) in pypi {
        match key.name.as_ref() {
            "url" | "username" | "password" => {
                value.as_str()?;
            }
            "ignore_stored_index" => entries.ignore_stored = Some(value.as_bool()?),
            name => {
                let table = value.as_table()?;
                if !is_followed_store(table) {
                    return None;
                }
                // A table without a URL holds only a login.
                if let Some(declared) = pdm_declaration(table, Some(name)) {
                    entries.stored.push((name, declared));
                }
            }
        }
    }
    entries.default = pdm_declaration(pypi, None);
    Some(entries)
}

/// Whether a `pypi.<name>` table sets only what is followed of a stored index.
fn is_followed_store(table: &Table<'_>) -> bool {
    table.iter().all(|(key, value)| match key.name.as_ref() {
        "url" | "username" | "password" => value.as_str().is_some(),
        "type" => value.as_str() == Some("index"),
        _ => false,
    })
}

fn pdm_declaration<'a>(table: &'a Table<'_>, name: Option<&'a str>) -> Option<Declaration<'a>> {
    let text = |key: &str| table.get(key).and_then(Value::as_str);
    Some(Declaration {
        url: text("url")?,
        name,
        username: text("username"),
        password: text("password"),
        ..Declaration::default()
    })
}

/// Whether `variable` names a variable that adds indexes, which a collecting scan has read.
pub(super) fn is_extra_variable(variable: &str) -> bool {
    ExtraIndexVariable::ALL
        .iter()
        .any(|extra| extra.name() == variable)
}
