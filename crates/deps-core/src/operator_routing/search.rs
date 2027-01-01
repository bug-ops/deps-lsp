//! Several indexes in the place of one: which they are and in which order a package is asked of
//! them (#2667).

use std::collections::BTreeSet;
use std::future::Future;

use super::{IndexReach, OperatorIndex, OperatorRoute, OperatorSetting};
use crate::config_trust::{OperatorEnvName, OperatorEnvValue};
use crate::net_policy::EnvSource;
use crate::{Result, hash_routing_key};

/// The most operator indexes one search asks; a configuration naming more is not followed.
pub const MAX_SEARCH_MEMBERS: usize = 8;

/// How the members of a search are asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SearchOrder {
    /// One after another until one has the package, as uv does.
    FirstWithPackage,
    /// All of them, their versions taken together, as pip and PDM do.
    BestOfAll,
}

impl SearchOrder {
    /// Awaits the members' `lookups` of one package in this order, so that a lookup not awaited
    /// sends nothing. A lookup answers `None` for a member without the package; the answers of
    /// the others are returned in the members' order. Any error ends the search, so that no
    /// partial answer is taken for a whole one.
    ///
    /// # Errors
    ///
    /// Returns the first error of a lookup, in the members' order.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::operator_routing::SearchOrder;
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let lookups = || [1, 2, 3].map(|member| async move { Ok((member > 1).then_some(member)) });
    /// let first = SearchOrder::FirstWithPackage.ask(lookups()).await.unwrap();
    /// let all = SearchOrder::BestOfAll.ask(lookups()).await.unwrap();
    /// assert_eq!((first, all), (vec![2], vec![2, 3]));
    /// # }
    /// ```
    pub async fn ask<T, F>(self, lookups: impl IntoIterator<Item = F>) -> Result<Vec<T>>
    where
        F: Future<Output = Result<Option<T>>>,
    {
        match self {
            Self::FirstWithPackage => {
                for lookup in lookups {
                    if let Some(found) = lookup.await? {
                        return Ok(vec![found]);
                    }
                }
                Ok(Vec::new())
            }
            Self::BestOfAll => futures::future::join_all(lookups)
                .await
                .into_iter()
                .filter_map(Result::transpose)
                .collect(),
        }
    }
}

/// Whether the public index is a member of a search; when it is, it is asked last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublicIndex {
    /// The settings add indexes beside the public one.
    Member,
    /// The settings replace the public one.
    Absent,
}

/// The indexes an operator's settings search in the place of the public one alone.
///
/// # Examples
///
/// ```
/// use deps_core::net_policy::MapEnv;
/// use deps_core::operator_routing::{
///     IndexSearch, IndexVariable, OperatorIndex, PublicIndex, SearchOrder,
/// };
///
/// let env = MapEnv::new().with_var("PIP_INDEX_URL", "https://pypi.corp.example/simple");
/// let index = OperatorIndex::from_env(&env, IndexVariable::PipIndexUrl).unwrap();
///
/// let search = IndexSearch::new([index.clone()], SearchOrder::BestOfAll, PublicIndex::Member);
/// assert!(search.is_some());
/// // One index in the place of the public one is no search.
/// let alone = IndexSearch::new([index], SearchOrder::BestOfAll, PublicIndex::Absent);
/// assert!(alone.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexSearch {
    members: Vec<OperatorIndex>,
    /// That of the first member, which says why the packages are not looked up publicly.
    setting: OperatorSetting,
    order: SearchOrder,
    public: PublicIndex,
    reaches: BTreeSet<IndexReach>,
}

impl IndexSearch {
    /// A search of `members`, in lookup order. Members naming one index are one.
    ///
    /// `None` without a member, with more than [`MAX_SEARCH_MEMBERS`], with one index under two
    /// logins, and for a single member with the public index absent, which is no search.
    #[must_use]
    pub fn new(
        members: impl IntoIterator<Item = OperatorIndex>,
        order: SearchOrder,
        public: PublicIndex,
    ) -> Option<Self> {
        let distinct = distinct(members)?;
        let alone = distinct.len() == 1 && public == PublicIndex::Absent;
        if alone || distinct.len() > MAX_SEARCH_MEMBERS {
            return None;
        }
        let setting = distinct.first()?.setting.clone();
        let reaches = distinct.iter().flat_map(OperatorIndex::reaches).collect();
        Some(Self {
            members: distinct,
            setting,
            order,
            public,
            reaches,
        })
    }

    /// The operator's indexes, in lookup order.
    #[must_use]
    pub fn members(&self) -> &[OperatorIndex] {
        &self.members
    }

    /// How the members are asked.
    #[must_use]
    pub const fn order(&self) -> SearchOrder {
        self.order
    }

    /// Whether the public index is asked too.
    #[must_use]
    pub const fn public(&self) -> PublicIndex {
        self.public
    }

    /// The setting that names the first member.
    #[must_use]
    pub const fn setting(&self) -> &OperatorSetting {
        &self.setting
    }

    /// Which manifests the settings of the search move to it.
    pub fn reaches(&self) -> impl Iterator<Item = IndexReach> {
        self.reaches.iter().copied()
    }

    /// Adds the reach of `other` when it is the same search, and says whether it is: the same
    /// members in the same order, asked the same way.
    #[must_use]
    pub fn merge(&mut self, other: &Self) -> bool {
        let same = self.order == other.order
            && self.public == other.public
            && self.members.len() == other.members.len()
            && self
                .members
                .iter_mut()
                .zip(&other.members)
                .all(|(member, found)| member.merge(found));
        if same {
            self.reaches.extend(&other.reaches);
        }
        same
    }

    /// The key a client for this search is registered under, which shows no URL and no login.
    #[must_use]
    pub fn routing_key(&self, namespace: &str) -> String {
        let mut parts: Vec<String> = self
            .members
            .iter()
            .map(|member| member.routing_key(namespace))
            .collect();
        parts.push(format!("{:?} {:?}", self.order, self.public));
        hash_routing_key(namespace, parts.iter().map(String::as_str))
    }
}

/// `members` with those naming one index made one, `None` when two of them log in differently.
fn distinct(members: impl IntoIterator<Item = OperatorIndex>) -> Option<Vec<OperatorIndex>> {
    let mut distinct: Vec<OperatorIndex> = Vec::new();
    for member in members {
        match distinct.iter_mut().find(|held| held.url == member.url) {
            Some(held) => {
                if !held.merge(&member) {
                    return None;
                }
            }
            None => distinct.push(member),
        }
    }
    Some(distinct)
}

impl OperatorRoute {
    /// The route that asks `members` in `order`, the public index included as `public` says:
    /// [`Self::Index`] for one index in the place of the public one, else [`Self::Search`].
    ///
    /// `None` where [`IndexSearch::new`] gives none for a reason other than there being only
    /// one index.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::net_policy::MapEnv;
    /// use deps_core::operator_routing::{
    ///     IndexVariable, OperatorIndex, OperatorRoute, PublicIndex, SearchOrder,
    /// };
    ///
    /// let env = MapEnv::new().with_var("PIP_INDEX_URL", "https://pypi.corp.example/simple");
    /// let index = OperatorIndex::from_env(&env, IndexVariable::PipIndexUrl).unwrap();
    ///
    /// let route = OperatorRoute::of_indexes(
    ///     [index.clone(), index.clone()],
    ///     SearchOrder::BestOfAll,
    ///     PublicIndex::Absent,
    /// );
    /// assert_eq!(route, Some(OperatorRoute::Index(index)));
    /// ```
    #[must_use]
    pub fn of_indexes(
        members: impl IntoIterator<Item = OperatorIndex>,
        order: SearchOrder,
        public: PublicIndex,
    ) -> Option<Self> {
        let mut distinct = distinct(members)?;
        if distinct.len() == 1 && public == PublicIndex::Absent {
            return distinct.pop().map(Self::Index);
        }
        IndexSearch::new(distinct, order, public).map(Self::Search)
    }
}

/// A variable holding any number of indexes that are searched beside the default one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtraIndexVariable {
    /// `PIP_EXTRA_INDEX_URL`.
    PipExtraIndexUrl,
    /// `UV_INDEX`, whose entries may be written `name=url`.
    UvIndex,
    /// `UV_EXTRA_INDEX_URL`.
    UvExtraIndexUrl,
}

impl ExtraIndexVariable {
    /// Every variable of the kind.
    pub const ALL: [Self; 3] = [Self::PipExtraIndexUrl, Self::UvIndex, Self::UvExtraIndexUrl];

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PipExtraIndexUrl => "PIP_EXTRA_INDEX_URL",
            Self::UvIndex => "UV_INDEX",
            Self::UvExtraIndexUrl => "UV_EXTRA_INDEX_URL",
        }
    }

    const fn names_entries(self) -> bool {
        match self {
            Self::UvIndex => true,
            Self::PipExtraIndexUrl | Self::UvExtraIndexUrl => false,
        }
    }
}

/// One entry of an [`ExtraIndexVariable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtraEntry {
    /// The public index.
    Public,
    /// Another index, with the name the entry gives it.
    Index {
        /// The name uv's login variables carry.
        name: Option<String>,
        /// The index.
        index: Box<OperatorIndex>,
    },
}

impl OperatorIndex {
    /// The entries of `variable` in `env`, space separated; empty when it is unset. `None` when
    /// an entry is neither the public index nor an index [`Self::from_env`] would accept.
    ///
    /// # Examples
    ///
    /// ```
    /// # use std::assert_matches;
    /// use deps_core::net_policy::MapEnv;
    /// use deps_core::operator_routing::{ExtraEntry, ExtraIndexVariable, OperatorIndex};
    ///
    /// let env = MapEnv::new().with_var(
    ///     "UV_INDEX",
    ///     "corp=https://pypi.corp.example/simple https://pypi.org/simple",
    /// );
    /// let entries = OperatorIndex::from_env_list(&env, ExtraIndexVariable::UvIndex).unwrap();
    /// assert_matches!(&entries[0], ExtraEntry::Index { name, .. } if name.as_deref() == Some("corp"));
    /// assert_eq!(entries[1], ExtraEntry::Public);
    /// ```
    #[must_use]
    pub fn from_env_list(
        env: &(impl EnvSource + ?Sized),
        variable: ExtraIndexVariable,
    ) -> Option<Vec<ExtraEntry>> {
        let name = OperatorEnvName::fixed(variable.name());
        if env
            .var_os(variable.name())
            .is_none_or(|value| value.is_empty())
        {
            return Some(Vec::new());
        }
        let value = OperatorEnvValue::read(env, &name)?;
        value
            .as_str()
            .split_whitespace()
            .map(|entry| {
                if super::is_public_pypi_index(entry) {
                    return Some(ExtraEntry::Public);
                }
                let (entry_name, url) = if variable.names_entries() {
                    let url = super::without_index_name(entry);
                    let entry_name = entry
                        .strip_suffix(url)
                        .and_then(|prefix| prefix.strip_suffix('='));
                    (entry_name, url)
                } else {
                    (None, entry)
                };
                let (url, login) = super::accepted_index_url(url)?;
                let setting = OperatorSetting::Variable(name.clone());
                Some(ExtraEntry::Index {
                    name: entry_name.map(str::to_owned),
                    index: Box::new(Self::declared(setting, url, IndexReach::Every, login)),
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_policy::MapEnv;
    use crate::operator_routing::IndexVariable;

    fn index(url: &str) -> OperatorIndex {
        let env = MapEnv::new().with_var("PIP_INDEX_URL", url);
        OperatorIndex::from_env(&env, IndexVariable::PipIndexUrl).unwrap()
    }

    fn search(urls: &[&str], public: PublicIndex) -> Option<IndexSearch> {
        IndexSearch::new(
            urls.iter().map(|url| index(url)),
            SearchOrder::BestOfAll,
            public,
        )
    }

    #[test]
    fn a_search_has_one_to_eight_distinct_members() {
        let urls: Vec<String> = (0..9)
            .map(|n| format!("https://i{n}.corp.example"))
            .collect();
        let urls: Vec<&str> = urls.iter().map(String::as_str).collect();

        assert!(search(&[], PublicIndex::Member).is_none());
        assert!(search(&urls[..8], PublicIndex::Absent).is_some());
        assert!(search(&urls, PublicIndex::Absent).is_none());
        let twice = search(&[urls[0], urls[0]], PublicIndex::Member).unwrap();
        assert_eq!(twice.members().len(), 1);
        assert!(search(&[urls[0], urls[0]], PublicIndex::Absent).is_none());
        let two_logins = ["https://a:1@r.corp.example", "https://b:2@r.corp.example"];
        assert!(search(&two_logins, PublicIndex::Member).is_none());
    }

    #[test]
    fn only_the_same_search_merges() {
        let one = "https://one.corp.example";
        let two = "https://two.corp.example";
        let mut first = search(&[one, two], PublicIndex::Member).unwrap();

        assert!(first.merge(&search(&[one, two], PublicIndex::Member).unwrap()));
        assert!(!first.merge(&search(&[two, one], PublicIndex::Member).unwrap()));
        assert!(!first.merge(&search(&[one, two], PublicIndex::Absent).unwrap()));
    }
}
