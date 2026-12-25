//! Build flavour of a Maven version, such as the `-jre` and `-android` builds of Guava.

use deps_core::edit::FixCandidates;
use deps_core::{ConcreteVersion, VersionReq};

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

    const fn suffix(self) -> &'static str {
        match self {
            Self::Jre => "-jre",
            Self::Android => "-android",
        }
    }
}

fn without_flavour(version: &str) -> &str {
    Flavour::split(version).map_or(version, |(base, _)| base)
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
    // `[1.0-android]` pins a version and Gradle's `1.0-android!!` is a strict one.
    let wanted = declared
        .and_then(|requirement| Flavour::of(requirement.as_str().trim_end_matches([']', '!'])))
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

    use deps_core::RemovalStatus;
    use deps_core::edit::{FixTargetContext, resolve_recommended_fix};
    use deps_core::lsp_helpers::PackageVersions;
    use deps_core::osv::{Advisory, Capped, DependencyVulnerabilities, OsvVersion, VulnSeverity};

    use super::*;
    use crate::MavenFormatter;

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
