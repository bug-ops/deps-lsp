//! One release shipped as several builds, and how a declaration of one build reads the
//! package-wide version entry.
//!
//! "Latest" is picked once per package name, so two declarations of different builds would
//! otherwise share it. Every per-declaration reader narrows the entry to its own build first.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;

use super::{
    CandidatesEnd, CooldownCandidates, PackageVersions, RequirementResolution, VersionData,
};
use crate::{CachedVersionsMap, ConcreteVersion, NormalizedName, PackageKey, VersionReq};

/// A build of a release that ships as several, such as the `-android` build of Guava.
///
/// An ecosystem names its builds through
/// [`RequirementResolution::build_variant`]; equal values are the same build.
///
/// # Examples
///
/// ```
/// use deps_core::BuildVariant;
///
/// assert_eq!(BuildVariant::new("android"), BuildVariant::new("android"));
/// assert_eq!(BuildVariant::new("android").to_string(), "android");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BuildVariant(&'static str);

impl BuildVariant {
    /// The build called `name`.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        Self(name)
    }
}

impl fmt::Display for BuildVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl PackageVersions {
    /// The entry as a declaration of `declared` reads it.
    ///
    /// An entry the fetch judged for that build ([`Self::with_judged_build`]) is read as it is.
    /// Otherwise, where `declared` names a build that [`Self::latest`] is not of, `latest` is the newest
    /// stable release of that build, so an update never switches the build (#2721, #2722).
    /// Releases naming no build fit every declaration. Release-age candidates are those searched
    /// for the declared build where the entry has such a list
    /// ([`CooldownCandidates::with_builds`]). Candidates and a GOSSIP
    /// exclusion of another build are dropped, also where `latest` already fits, and the
    /// version GOSSIP excluded is never picked. The entry is borrowed unchanged when nothing
    /// has to change, or when `latest` is of another build and no stable release of the
    /// declared one can be picked.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::PackageVersions;
    /// use deps_core::test_util::StubFormatter;
    ///
    /// // `StubFormatter` names no builds, so every declaration reads the entry as it is.
    /// let versions = PackageVersions::latest_only("1.0.0");
    /// let declared = deps_core::VersionReq::new("0.9.0");
    /// let read = versions.for_declaration(Some(&declared), &StubFormatter::DEFAULT);
    /// assert_eq!(read.latest, "1.0.0");
    /// ```
    #[must_use]
    pub fn for_declaration<F: RequirementResolution + ?Sized>(
        &self,
        declared: Option<&VersionReq>,
        formatter: &F,
    ) -> Cow<'_, Self> {
        declared
            .and_then(|declared| self.of_declared_build(declared, formatter))
            .map_or(Cow::Borrowed(self), Cow::Owned)
    }

    fn of_declared_build<F: RequirementResolution + ?Sized>(
        &self,
        declared: &VersionReq,
        formatter: &F,
    ) -> Option<Self> {
        let wanted = formatter.build_variant(declared.as_str())?;
        if let Some((_, judged)) = self.judged_builds().find(|(build, _)| *build == wanted) {
            return Some(judged.clone());
        }
        let build = |version: &ConcreteVersion| formatter.build_variant(version.as_str());
        let fits = |version: &ConcreteVersion| build(version).is_none_or(|build| build == wanted);
        let searched = self.cooldown_candidates.of_build(wanted);
        let list = searched.unwrap_or(&self.cooldown_candidates);
        let candidates = || list.entries().iter().filter(|entry| fits(&entry.version));
        let excluded = self.gossip_excluded_version.as_ref();
        let excluded_of_build = || excluded.filter(|version| fits(version)).cloned();
        if fits(&self.latest) {
            if searched.is_none()
                && excluded.is_none_or(fits)
                && candidates().count() == list.entries().len()
            {
                return None;
            }
            return Some(Self {
                cooldown_candidates: CooldownCandidates::new(
                    candidates().cloned().collect(),
                    list.end(),
                ),
                gossip_excluded_version: excluded_of_build(),
                ..self.clone()
            });
        }
        let prereleases: HashSet<&ConcreteVersion> = self.prereleases.iter().collect();
        let usable = |version: &ConcreteVersion| {
            !prereleases.contains(version)
                && excluded != Some(version)
                && !super::formatter::is_yanked(self, version)
        };
        // Without a stable release of the build, "latest" would be an old build-less one.
        if !self
            .available
            .iter()
            .any(|version| usable(version) && build(version) == Some(wanted))
        {
            return None;
        }
        let at = self
            .available
            .iter()
            .position(|version| usable(version) && fits(version))?;
        let latest = self.available.get(at)?.clone();
        let older = self.available.get(at + 1..)?;
        let older_candidates = candidates()
            .filter(|entry| older.contains(&entry.version))
            .cloned()
            .collect();
        Some(Self {
            published_at: self.published_at_of(&latest),
            missing_publish_time: self.missing_publish_time_of(&latest),
            // Collected below the package-wide `latest`, so some of this build may be missing.
            cooldown_candidates: CooldownCandidates::new(
                older_candidates,
                CandidatesEnd::Truncated,
            ),
            gossip_excluded_version: excluded_of_build(),
            latest,
            ..self.clone()
        })
    }
}

/// The substitutes of a [`FallbackView`] for the builds the declarations name.
pub(crate) type BuildSubstitutes = HashMap<(NormalizedName, BuildVariant), PackageVersions>;

fn build_substitute<'a, F: RequirementResolution + ?Sized>(
    builds: &'a BuildSubstitutes,
    name: &NormalizedName,
    declared: Option<&VersionReq>,
    formatter: &F,
) -> Option<&'a PackageVersions> {
    let build = formatter.build_variant(declared?.as_str())?;
    builds.get(&(name.clone(), build))
}

/// The registry data with each held release replaced by the newest eligible one, as
/// [`super::cooldown_fallback_view`] builds it.
///
/// It holds one entry per package and one per build a declaration of it names, so a held
/// release is replaced within the declaration's own build (#2721).
#[derive(Debug, Clone)]
pub struct FallbackView {
    packages: CachedVersionsMap,
    builds: BuildSubstitutes,
    substituted: bool,
}

impl FallbackView {
    pub(super) const fn new(
        packages: CachedVersionsMap,
        builds: BuildSubstitutes,
        substituted: bool,
    ) -> Self {
        Self {
            packages,
            builds,
            substituted,
        }
    }

    /// Whether any held release has an eligible substitute, so there is something to verify
    /// or plan beyond the registry data itself.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::FallbackView;
    ///
    /// assert!(!FallbackView::from(std::collections::HashMap::new()).is_substituted());
    /// ```
    #[must_use]
    pub const fn is_substituted(&self) -> bool {
        self.substituted
    }

    /// The entry of `name` as a declaration of `declared` reads it, a held release replaced.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::test_util::StubFormatter;
    /// use deps_core::{FallbackView, NormalizedName, PackageVersions};
    /// use std::collections::HashMap;
    ///
    /// let name = NormalizedName::for_test("serde");
    /// let entries = HashMap::from([(name.clone(), PackageVersions::latest_only("1.0.0"))]);
    /// let view = FallbackView::from(entries);
    ///
    /// let read = view.declared_entry(&name, None, &StubFormatter::DEFAULT);
    /// assert!(read.is_some_and(|entry| entry.latest == "1.0.0"));
    /// ```
    #[must_use]
    pub fn declared_entry<F: RequirementResolution + ?Sized>(
        &self,
        name: &NormalizedName,
        declared: Option<&VersionReq>,
        formatter: &F,
    ) -> Option<Cow<'_, PackageVersions>> {
        if let Some(substitute) = build_substitute(&self.builds, name, declared, formatter) {
            return Some(Cow::Borrowed(substitute));
        }
        self.packages
            .get(name)
            .map(|entry| entry.for_declaration(declared, formatter))
    }

    /// `versions` reading these substitutes, see [`VersionData::for_fallback`].
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::test_util::StubFormatter;
    /// use deps_core::{
    ///     FallbackView, NormalizedName, PackageKey, PackageName, PackageVersions, VersionData,
    /// };
    /// use std::collections::HashMap;
    ///
    /// let cached = HashMap::new();
    /// let resolved = HashMap::new();
    /// let name = NormalizedName::for_test("serde");
    /// let view = FallbackView::from(HashMap::from([(
    ///     name,
    ///     PackageVersions::latest_only("1.0.0"),
    /// )]));
    ///
    /// let versions = view.read(VersionData::new(&cached, &resolved));
    /// let key = PackageKey::new(&PackageName::new("serde"), &StubFormatter::DEFAULT);
    /// assert!(versions.cached_for(&key).is_some());
    /// ```
    #[must_use]
    pub fn read<'a, 'b: 'a>(&'a self, versions: VersionData<'b>) -> VersionData<'a> {
        let mut read = versions.for_fallback(&self.packages);
        read.build_substitutes = Some(&self.builds);
        read
    }
}

impl From<CachedVersionsMap> for FallbackView {
    /// Takes each entry as the substitute of its package, the same for every build of it.
    fn from(packages: CachedVersionsMap) -> Self {
        let substituted = !packages.is_empty();
        Self::new(packages, BuildSubstitutes::new(), substituted)
    }
}

/// The registry map of a [`VersionData`] as one declaration reads it, see
/// [`PackageVersions::for_declaration`].
pub(crate) struct DeclarationView(Option<CachedVersionsMap>);

impl DeclarationView {
    pub(crate) fn of<F: RequirementResolution + ?Sized>(
        versions: &VersionData<'_>,
        key: &PackageKey,
        declared: Option<&VersionReq>,
        formatter: &F,
    ) -> Self {
        Self(versions.cached_for(key).and_then(|cached| {
            let substitute = versions
                .build_substitutes
                .and_then(|builds| build_substitute(builds, key.normalized(), declared, formatter));
            let read = match substitute {
                Some(substitute) => substitute.clone(),
                None => match cached.for_declaration(declared, formatter) {
                    Cow::Owned(read) => read,
                    Cow::Borrowed(_) => return None,
                },
            };
            Some(CachedVersionsMap::from([(key.normalized().clone(), read)]))
        }))
    }

    /// `versions` reading this view; everything but the registry map is unchanged.
    pub(crate) fn apply<'a>(&'a self, versions: VersionData<'a>) -> VersionData<'a> {
        match &self.0 {
            Some(cached) => versions.with_cached(cached),
            None => versions,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::PublishTime;
    use crate::lsp_helpers::CooldownFallback;

    struct Suffixed;

    impl RequirementResolution for Suffixed {
        fn build_variant(&self, text: &str) -> Option<BuildVariant> {
            match text.rsplit_once('-')?.1 {
                "a" => Some(BuildVariant::new("a")),
                "b" => Some(BuildVariant::new("b")),
                _ => None,
            }
        }
    }

    fn entry(latest: &str, available: &[&str]) -> PackageVersions {
        PackageVersions::new(
            latest.into(),
            available.iter().map(|v| ConcreteVersion::new(*v)).collect(),
        )
    }

    fn latest_for(entry: &PackageVersions, declared: &str) -> String {
        entry
            .for_declaration(Some(&VersionReq::new(declared)), &Suffixed)
            .latest
            .to_string()
    }

    #[test]
    fn latest_stays_in_the_declared_build() {
        let versions = entry("3-b", &["3-b", "3-a", "2-b", "2-a"]);
        for (declared, expected) in [("1-a", "3-a"), ("1-b", "3-b"), ("1", "3-b")] {
            assert_eq!(latest_for(&versions, declared), expected, "{declared}");
        }
    }

    #[test]
    fn a_judged_build_is_read_instead_of_a_derived_one() {
        let versions = entry("3-b", &["3-b", "3-a", "2-a"])
            .with_judged_build(BuildVariant::new("a"), entry("2-a", &["3-b", "3-a", "2-a"]));

        for (declared, expected) in [("1-a", "2-a"), ("1-b", "3-b"), ("1", "3-b")] {
            assert_eq!(latest_for(&versions, declared), expected, "{declared}");
        }
    }

    #[test]
    fn a_newer_release_naming_no_build_fits_every_declaration() {
        assert_eq!(latest_for(&entry("4", &["4", "3-b", "3-a"]), "1-a"), "4");
    }

    #[test]
    fn a_build_without_a_stable_release_keeps_the_package_latest() {
        let versions = entry("3-b", &["3-b", "2-a", "1"])
            .with_prereleases(Arc::from(vec![ConcreteVersion::new("2-a")]));
        assert_eq!(latest_for(&versions, "1-a"), "3-b");
    }

    fn candidate(version: &str) -> CooldownFallback {
        CooldownFallback::new(version.into(), PublishTime::from_unix_secs(1))
    }

    fn offered(versions: &PackageVersions) -> Vec<String> {
        versions
            .cooldown_candidates
            .entries()
            .iter()
            .map(|c| c.version.to_string())
            .collect()
    }

    #[test]
    fn a_fitting_latest_still_drops_what_belongs_to_the_other_build() {
        let versions = entry("3-b", &["3-b", "3-a", "2-b", "2-a"])
            .with_cooldown_candidates(CooldownCandidates::new(
                ["3-a", "2-b", "2-a"].map(candidate).to_vec(),
                CandidatesEnd::Exhausted,
            ))
            .with_gossip_excluded_version("4-a".into());

        let read = versions.for_declaration(Some(&VersionReq::new("1-b")), &Suffixed);

        assert_eq!(read.latest.as_str(), "3-b");
        assert_eq!(offered(&read), ["2-b"]);
        assert_eq!(read.cooldown_candidates.end(), CandidatesEnd::Exhausted);
        assert_eq!(read.gossip_excluded_version, None);
    }

    #[test]
    fn an_exclusion_of_the_declared_build_stays_attributed() {
        let versions = entry("3-b", &["3-b"]).with_gossip_excluded_version("4-b".into());

        let read = versions.for_declaration(Some(&VersionReq::new("1-b")), &Suffixed);

        assert_eq!(read.gossip_excluded_version, Some("4-b".into()));
    }

    #[test]
    fn a_build_with_its_own_list_reads_it_and_its_end() {
        let list = |versions: &[&str], end| {
            CooldownCandidates::new(versions.iter().map(|v| candidate(v)).collect(), end)
        };
        let versions = entry("3-b", &["3-b", "3-a", "2-b", "2-a"]).with_cooldown_candidates(
            list(&["3-a"], CandidatesEnd::Truncated).with_builds(vec![(
                BuildVariant::new("b"),
                list(&["2-b"], CandidatesEnd::Exhausted),
            )]),
        );

        let read = versions.for_declaration(Some(&VersionReq::new("1-b")), &Suffixed);

        assert_eq!(offered(&read), ["2-b"]);
        assert_eq!(read.cooldown_candidates.end(), CandidatesEnd::Exhausted);
    }

    #[test]
    fn a_view_of_no_entries_has_no_substitute() {
        assert!(!FallbackView::from(CachedVersionsMap::new()).is_substituted());
    }

    #[test]
    fn a_release_gossip_excluded_is_never_the_build_latest() {
        let versions =
            entry("3-b", &["3-b", "3-a", "2-a"]).with_gossip_excluded_version("3-a".into());

        let read = versions.for_declaration(Some(&VersionReq::new("1-a")), &Suffixed);

        assert_eq!(read.latest.as_str(), "2-a");
        assert_eq!(read.gossip_excluded_version, Some("3-a".into()));
    }

    #[test]
    fn only_older_candidates_of_the_build_stand_in_for_the_new_latest() {
        let versions = entry("3-b", &["3-b", "3-a", "2-b", "2-a"]).with_cooldown_candidates(
            CooldownCandidates::new(
                ["3-a", "2-b", "2-a"].map(candidate).to_vec(),
                CandidatesEnd::Exhausted,
            ),
        );

        let read = versions.for_declaration(Some(&VersionReq::new("1-a")), &Suffixed);

        assert_eq!(offered(&read), ["2-a"]);
        assert_eq!(read.cooldown_candidates.end(), CandidatesEnd::Truncated);
    }
}
