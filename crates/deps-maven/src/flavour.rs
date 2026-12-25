//! Build flavour of a Maven version, such as the `-jre` and `-android` builds of Guava.

use std::ops::Range;

use deps_core::edit::FixCandidates;
use deps_core::{
    BuildVariant, ConcreteVersion, PreparedSelection, Registry, SelectionContext, Version,
    VersionReq,
};

use crate::version::compare_versions;

/// The platform a release is built for, read from the last `-` token of its version.
///
/// Only exactly `jre` and `android` are flavours: `jre8`-style suffixes name a Java level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flavour {
    Jre,
    Android,
}

impl Flavour {
    fn split(version: &str) -> Option<(&str, Self)> {
        let (base, token) = version.rsplit_once('-')?;
        match token {
            "jre" => Some((base, Self::Jre)),
            "android" => Some((base, Self::Android)),
            _ => None,
        }
    }

    fn of(version: &str) -> Option<Self> {
        Self::split(version).map(|(_, flavour)| flavour)
    }

    /// The flavour a declared version names: `[1.0-android]` pins a version and Gradle's
    /// `1.0-android!!` is a strict one.
    fn declared(version: &str) -> Option<Self> {
        Self::of(version.trim_end_matches([']', '!']))
    }

    /// Whether `version` can be offered to a document using this flavour.
    fn accepts(self, version: &str) -> bool {
        Self::of(version).is_none_or(|flavour| flavour == self)
    }

    const fn suffix(self) -> &'static str {
        match self {
            Self::Jre => "-jre",
            Self::Android => "-android",
        }
    }

    const fn variant(self) -> BuildVariant {
        match self {
            Self::Jre => BuildVariant::new("jre"),
            Self::Android => BuildVariant::new("android"),
        }
    }
}

/// The build a declared or published version names.
pub(crate) fn build_variant(text: &str) -> Option<BuildVariant> {
    Flavour::declared(text).map(Flavour::variant)
}

fn without_flavour(version: &str) -> &str {
    Flavour::split(version).map_or(version, |(base, _)| base)
}

/// Latest selection for a document whose in-use versions share one flavour (#2688): releases of
/// the other flavour are skipped, unflavoured ones are not.
///
/// The registry's own pick stands when an in-use version names no flavour or they disagree (each
/// declaration then narrows it to its own build, #2721), or when the package lists no stable
/// release of their flavour: an old pre-release would be "latest".
/// Otherwise a range with no stable release to offer in that flavour yields no pick.
pub(crate) struct FlavouredSelection<'a, R: ?Sized> {
    registry: &'a R,
    versions: &'a [Box<dyn Version>],
    wanted: Option<Flavour>,
}

impl<'a, R: Registry + ?Sized> FlavouredSelection<'a, R> {
    pub(crate) fn new(
        registry: &'a R,
        versions: &'a [Box<dyn Version>],
        in_use: &[ConcreteVersion],
    ) -> Self {
        let mut flavours = in_use.iter().map(|v| Flavour::declared(v.as_str()));
        let wanted = flavours
            .next()
            .flatten()
            .filter(|first| flavours.all(|other| other == Some(*first)))
            .filter(|wanted| {
                versions.iter().any(|v| {
                    !v.is_prerelease() && Flavour::of(v.version_string().as_str()) == Some(*wanted)
                })
            });
        Self {
            registry,
            versions,
            wanted,
        }
    }
}

impl<R: Registry + ?Sized> PreparedSelection for FlavouredSelection<'_, R> {
    fn select(
        &self,
        range: Range<usize>,
        req: &VersionReq,
        selection_context: &SelectionContext,
    ) -> Option<usize> {
        // Also bounds the walk below to one pass over the range.
        if let Some(wanted) = self.wanted
            && !self
                .versions
                .get(range.clone())?
                .iter()
                .any(|v| !v.is_prerelease() && wanted.accepts(v.version_string().as_str()))
        {
            return None;
        }
        let mut start = range.start;
        loop {
            let rest = self.versions.get(start..range.end)?;
            let pick = self
                .registry
                .select_latest_matching(rest, req, selection_context)?;
            let other_flavour = self.wanted.is_some_and(|wanted| {
                rest.get(pick)
                    .is_some_and(|v| !wanted.accepts(v.version_string().as_str()))
            });
            if !other_flavour {
                return Some(start - range.start + pick);
            }
            start += pick + 1;
        }
    }
}

/// The build of the fix `target` in the flavour the dependency uses (#2657), or `None` to keep
/// `target`.
///
/// The flavour is that of the `declared` version, else that of the registry `latest`. The same
/// base version in that flavour wins, even when it sorts below `target`; else the smallest higher
/// version that has it on the same compatibility line.
pub(crate) fn preferred_build<'v>(
    target: &str,
    declared: Option<&VersionReq>,
    candidates: &FixCandidates<'v>,
) -> Option<&'v ConcreteVersion> {
    let wanted = declared
        .and_then(|requirement| Flavour::declared(requirement.as_str()))
        .or_else(|| Flavour::of(candidates.latest().as_str()))?;
    let base = match Flavour::split(target) {
        Some((_, flavour)) if flavour == wanted => return None,
        Some((base, _)) => base,
        None => target,
    };
    let same_base = format!("{base}{}", wanted.suffix());
    // Maven orders `-android` below `-jre`, so the bound by `latest` ignores the flavour (#2664).
    let builds = || candidates.on_line_of_by_base(target, without_flavour);
    builds()
        .find(|candidate| candidate.as_str() == same_base)
        .or_else(|| {
            builds()
                .filter(|candidate| {
                    let version = candidate.as_str();
                    Flavour::of(version) == Some(wanted)
                        && compare_versions(version, target).is_gt()
                })
                .min_by(|a, b| compare_versions(a.as_str(), b.as_str()))
        })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use deps_core::RemovalStatus;
    use deps_core::edit::{FixTargetContext, resolve_recommended_fix};
    use deps_core::lsp_helpers::PackageVersions;
    use deps_core::osv::{Advisory, Capped, DependencyVulnerabilities, OsvVersion, VulnSeverity};
    use deps_core::{HttpCache, existence_wildcard_req};

    use super::*;
    use crate::types::MavenVersion;
    use crate::{MavenCentralRegistry, MavenFormatter};

    /// The version latest selection takes from `listed[range]` for a document using `in_use`.
    fn latest_in<'a>(listed: &[&'a str], range: Range<usize>, in_use: &[&str]) -> Option<&'a str> {
        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let versions: Vec<Box<dyn Version>> = listed
            .iter()
            .map(|v| {
                Box::new(MavenVersion {
                    version: (*v).into(),
                    published_at: None,
                }) as Box<dyn Version>
            })
            .collect();
        let in_use: Vec<_> = in_use.iter().map(|v| ConcreteVersion::new(*v)).collect();
        let start = range.start;
        registry
            .prepare_selection_for(&versions, &in_use)
            .select(
                range,
                &existence_wildcard_req(),
                &SelectionContext::default(),
            )
            .map(|pick| listed[start + pick])
    }

    fn latest_for<'a>(listed: &[&'a str], in_use: &[&str]) -> Option<&'a str> {
        latest_in(listed, 0..listed.len(), in_use)
    }

    /// `get_versions` order: the `<release>` entry first, the rest newest first.
    const RELEASES: &[&str] = &[
        "33.8.0-jre",
        "33.8.0-android",
        "33.7.2-jre",
        "33.7.2-android",
        "31.1-jre",
        "31.1-android",
        "r09",
    ];

    /// #2688: a plain update of `31.1-android` must not move it to the `-jre` build.
    #[test]
    fn latest_keeps_the_flavour_in_use() {
        for (in_use, expected) in [
            (&["31.1-android"][..], "33.8.0-android"),
            (&["31.1-android!!"], "33.8.0-android"),
            (&["31.1-jre"], "33.8.0-jre"),
            (&["31.1"], "33.8.0-jre"),
            (&[], "33.8.0-jre"),
        ] {
            assert_eq!(latest_for(RELEASES, in_use), Some(expected), "{in_use:?}");
        }
    }

    /// The list is selected per package name, so declarations that differ share the registry's
    /// pick, and each narrows it to its own build (#2721).
    #[test]
    fn disagreeing_flavours_keep_the_registry_pick() {
        for in_use in [["31.1-android", "31.1-jre"], ["31.1", "31.1-android"]] {
            assert_eq!(
                latest_for(RELEASES, &in_use),
                Some("33.8.0-jre"),
                "{in_use:?}"
            );
        }
    }

    #[test]
    fn a_declared_version_names_its_build() {
        for declared in ["31.1-android", "[31.1-android]", "31.1-android!!"] {
            assert_eq!(build_variant(declared), Some(Flavour::Android.variant()));
        }
        assert_eq!(build_variant("31.1-jre"), Some(Flavour::Jre.variant()));
        assert_eq!(build_variant("31.1"), None);
        assert_eq!(build_variant("[31.0-android,)"), None);
    }

    #[test]
    fn a_missing_twin_keeps_the_newest_release_of_the_flavour() {
        let releases = ["34.0-jre", "33.0-jre", "33.0-android", "r09"];
        assert_eq!(
            latest_for(&releases, &["31.1-android"]),
            Some("33.0-android")
        );
    }

    #[test]
    fn a_newer_unflavoured_release_is_not_skipped() {
        let releases = ["34.0", "33.0-jre", "33.0-android"];
        assert_eq!(latest_for(&releases, &["33.0-android"]), Some("34.0"));
    }

    #[test]
    fn no_release_of_the_flavour_keeps_the_registry_pick() {
        let releases = ["34.0-jre", "33.0-jre", "r09"];
        assert_eq!(latest_for(&releases, &["31.1-android"]), Some("34.0-jre"));
    }

    #[test]
    fn only_prereleases_of_the_flavour_keep_the_registry_pick() {
        let releases = ["34.0-jre", "33.0-jre", "31.0-rc1-android"];
        assert_eq!(latest_for(&releases, &["31.1-android"]), Some("34.0-jre"));
    }

    #[test]
    fn a_sub_range_is_indexed_from_its_start() {
        let end = RELEASES.len();
        assert_eq!(
            latest_in(RELEASES, 2..end, &["31.1-android"]),
            Some("33.7.2-android")
        );
        assert_eq!(latest_in(RELEASES, 2..3, &["31.1-android"]), None);
        assert_eq!(latest_in(RELEASES, 2..end + 1, &["31.1-android"]), None);
    }

    /// Counts how often selection reads whether a release is a pre-release.
    struct Counted {
        version: ConcreteVersion,
        reads: Arc<AtomicUsize>,
    }

    impl Version for Counted {
        fn version_string(&self) -> &ConcreteVersion {
            &self.version
        }

        fn is_prerelease(&self) -> bool {
            self.reads.fetch_add(1, Ordering::Relaxed);
            crate::version::is_prerelease(self.version.as_str())
        }
    }

    #[test]
    fn a_range_of_other_flavour_prereleases_is_read_once() {
        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let reads = Arc::new(AtomicUsize::new(0));
        let versions: Vec<Box<dyn Version>> = std::iter::once("2.0-android".to_string())
            .chain((1..=64).rev().map(|n| format!("1.0-rc{n}-jre")))
            .map(|version| {
                Box::new(Counted {
                    version: ConcreteVersion::new(version),
                    reads: Arc::clone(&reads),
                }) as Box<dyn Version>
            })
            .collect();
        let selection =
            registry.prepare_selection_for(&versions, &[ConcreteVersion::new("1.0-android")]);
        reads.store(0, Ordering::Relaxed);

        let pick = selection.select(
            1..versions.len(),
            &existence_wildcard_req(),
            &SelectionContext::default(),
        );

        assert_eq!(pick, None);
        assert!(reads.load(Ordering::Relaxed) < versions.len());
    }

    fn target(fixed: &str, declared: &str, available: &[&str], flagged: &[&str]) -> Option<String> {
        let advisory = Advisory::new(
            "GHSA-0000-0000-0000".into(),
            "2024-01-01T00:00:00Z".into(),
            VulnSeverity::High,
        )
        .expect("valid osv id")
        .with_fixed_versions(vec![OsvVersion::new(fixed)]);
        let dv = DependencyVulnerabilities::new(Capped::new(vec![Arc::new(advisory)], 1));
        let releases: Arc<[ConcreteVersion]> =
            available.iter().map(|v| ConcreteVersion::new(*v)).collect();
        let flagged: Arc<[(ConcreteVersion, RemovalStatus)]> = flagged
            .iter()
            .map(|v| (ConcreteVersion::new(*v), RemovalStatus::AdvisoryDeprecated))
            .collect();
        let latest = releases
            .first()
            .cloned()
            .expect("releases are listed newest first");
        let registry = PackageVersions::new(latest, releases).with_yanked(flagged);
        let declared = VersionReq::new(declared);
        let context = FixTargetContext::default()
            .with_registry(Some(&registry))
            .with_declared(Some(&declared));
        resolve_recommended_fix(&dv, context, &MavenFormatter)
            .ok()
            .map(|(_, version)| version)
    }

    const GUAVA: &[&str] = &[
        "33.0.0-jre",
        "32.1.0-android",
        "32.1.0-jre",
        "32.0.0-android",
        "32.0.0-jre",
        "31.0-jre",
    ];

    #[test]
    fn only_jre_and_android_are_flavours() {
        assert_eq!(Flavour::of("1.0-jre"), Some(Flavour::Jre));
        assert_eq!(Flavour::of("1.0-android"), Some(Flavour::Android));
        for other in ["1.0", "1.0-jre8", "1.0-rc1", "1.0-jre-SNAPSHOT"] {
            assert_eq!(Flavour::of(other), None, "{other}");
        }
    }

    #[test]
    fn the_declared_flavour_wins_over_that_of_latest() {
        let fixed = "32.0.0-jre";
        for declared in ["31.0-android", "[31.0-android]", "31.0-android!!"] {
            assert_eq!(
                target(fixed, declared, GUAVA, &[]).as_deref(),
                Some("32.0.0-android"),
                "{declared}"
            );
        }
    }

    #[test]
    fn a_target_already_in_the_wanted_flavour_is_kept() {
        assert_eq!(
            target("32.0.0-android", "31.0-android", GUAVA, &[]).as_deref(),
            Some("32.0.0-android")
        );
    }

    #[test]
    fn a_flagged_twin_gives_way_to_the_next_higher_release_of_the_flavour() {
        assert_eq!(
            target("32.0.0-android", "31.0-jre", GUAVA, &["32.0.0-jre"]).as_deref(),
            Some("32.1.0-jre")
        );
    }

    const ANDROID_LATEST: &[&str] = &["33.0.0-android", "33.1.0-jre", "33.0.0-jre", "31.0-jre"];

    #[test]
    fn the_twin_of_an_android_latest_is_picked() {
        assert_eq!(
            target("33.0.0-android", "31.0-jre", ANDROID_LATEST, &[]).as_deref(),
            Some("33.0.0-jre")
        );
    }

    #[test]
    fn a_build_above_the_base_of_latest_is_not_offered() {
        assert_eq!(
            target(
                "33.0.0-android",
                "31.0-jre",
                ANDROID_LATEST,
                &["33.0.0-jre"]
            )
            .as_deref(),
            Some("33.0.0-android")
        );
    }

    #[test]
    fn no_release_of_the_flavour_on_the_line_keeps_the_target() {
        let releases = ["33.0.0-android", "32.0.0-jre", "31.0-jre"];
        assert_eq!(
            target("32.0.0-jre", "31.0-android", &releases, &[]).as_deref(),
            Some("32.0.0-jre")
        );
    }
}
