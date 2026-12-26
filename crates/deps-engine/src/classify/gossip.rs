//! Per-version GOSSIP findings: which versions a release-age verdict rests on, and how far
//! ahead deps.dev is asked about them.
//!
//! A finding belongs to one exact version, so a verdict that moves on to an older release has to
//! ask about that release too. The fetch's own pick and [`settle_gossip_findings`] share one
//! [`Lookaheads`], which asks about each version once and stops after a fixed number of batches.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use deps_core::freshness::{FreshnessSettings, PublishTime};
use deps_core::lsp_helpers::{
    CachedVersionsMap, CooldownDisposition, PackageVersions, VersionData, cooldown_disposition,
};
use deps_core::native_cooldown::{NativeGate, native_cooldowns_by_name};
use deps_core::{
    BuildVariant, ConcreteVersion, GossipFindingsMap, GossipVersionLookup, NormalizedName,
    PackageGossipFindings, PackageKey, ParsedManifest, ResolvedCandidatesMap, ResolvedVersionsMap,
    merge_gossip_findings,
};
use tokio::time::Instant;

/// How many versions of one package each successive batch asks about.
const LOOKAHEAD_BATCHES: [usize; 4] = [1, 8, 32, 100];

/// How many versions the batches add up to.
pub(crate) const LOOKAHEAD_REACH: usize = 1 + 8 + 32 + 100;

/// Which versions of one package have been asked about, and how many more may be.
#[derive(Debug, Default)]
pub(crate) struct LookaheadSchedule {
    batches: usize,
    asked: HashSet<ConcreteVersion>,
}

impl LookaheadSchedule {
    /// The next batch: the versions of `order` not asked before, up to the batch's size.
    /// Empty once the last batch is used up.
    pub(crate) fn next<'a>(
        &mut self,
        order: impl IntoIterator<Item = &'a ConcreteVersion>,
    ) -> Vec<ConcreteVersion> {
        let Some(&size) = LOOKAHEAD_BATCHES.get(self.batches) else {
            return Vec::new();
        };
        let batch: Vec<ConcreteVersion> = order
            .into_iter()
            .filter(|version| self.asked.insert((*version).clone()))
            .take(size)
            .cloned()
            .collect();
        if !batch.is_empty() {
            self.batches += 1;
        }
        batch
    }

    /// Whether `version` was part of an earlier batch, answered or not.
    pub(crate) fn has_asked(&self, version: &ConcreteVersion) -> bool {
        self.asked.contains(version)
    }
}

/// The lookahead state of one document's cached entries: one per package, and one per declared
/// build of a package.
///
/// The fetch hands it on ([`crate::classify::fetch::FetchResult::lookaheads`]), so a package
/// whose batches are used up is not asked about again and its local release-age window decides.
#[derive(Debug, Default)]
pub struct Lookaheads(HashMap<(NormalizedName, Option<BuildVariant>), LookaheadSchedule>);

impl Lookaheads {
    pub(crate) fn schedule(
        &mut self,
        name: &NormalizedName,
        build: Option<BuildVariant>,
    ) -> &mut LookaheadSchedule {
        self.0.entry((name.clone(), build)).or_default()
    }

    pub(crate) fn insert(
        &mut self,
        name: NormalizedName,
        build: Option<BuildVariant>,
        schedule: LookaheadSchedule,
    ) {
        self.0.insert((name, build), schedule);
    }
}

/// One document's version data, as [`settle_gossip_findings`] judges it.
#[derive(Clone, Copy)]
pub struct SettleDocument<'a> {
    /// The parsed manifest, for its native release-age windows.
    pub manifest: &'a dyn ParsedManifest,
    /// The fetched versions of its dependencies.
    pub cached_versions: &'a CachedVersionsMap,
    /// The lock file's resolved versions.
    pub resolved_versions: &'a ResolvedVersionsMap,
    /// The lock file's per-name candidates.
    pub resolved_version_candidates: &'a ResolvedCandidatesMap,
}

/// The entries [`PackageVersions::for_declaration`] derives for the declared builds the fetch
/// attached no judged entry to, such as that of a range: their `latest` and candidates can name
/// versions no other entry rests on.
fn derived_entries(
    document: SettleDocument<'_>,
) -> HashMap<(NormalizedName, BuildVariant), PackageVersions> {
    let formatter = document.manifest.formatter();
    let mut derived = HashMap::new();
    document
        .manifest
        .for_each_formatted_dependency(&mut |bound| {
            let dep = bound.dependency();
            let Some(declared) = dep.version_requirement() else {
                return;
            };
            let Some(build) = formatter.build_variant(declared.as_str()) else {
                return;
            };
            let key = PackageKey::new(dep.name(), formatter);
            let Some(versions) = document.cached_versions.get(key.normalized()) else {
                return;
            };
            if versions.judged_builds().any(|(judged, _)| judged == build) {
                return;
            }
            if let Cow::Owned(entry) = versions.for_declaration(Some(declared), formatter) {
                derived.insert((key.normalized().clone(), build), entry);
            }
        });
    derived
}

/// The versions a verdict on `versions` rests on that have no finding yet, the decisive one
/// first.
fn unsettled<'a>(
    versions: &'a PackageVersions,
    name: &NormalizedName,
    freshness: FreshnessSettings,
    findings: &GossipFindingsMap,
    gate: Option<&NativeGate<'a>>,
    now: PublishTime,
    schedule: &LookaheadSchedule,
) -> Vec<&'a ConcreteVersion> {
    let known = |version: &ConcreteVersion| {
        findings
            .get(name)
            .and_then(|package: &PackageGossipFindings| package.for_version(version.as_str()))
            .is_some()
    };
    if !known(&versions.latest) && !schedule.has_asked(&versions.latest) {
        return vec![&versions.latest];
    }
    let newest = match cooldown_disposition(versions, name, freshness, Some(findings), gate, now) {
        CooldownDisposition::Blocked { newest, .. }
        | CooldownDisposition::NativeHeld { newest, .. } => newest.candidate(),
        CooldownDisposition::NotEvaluated | CooldownDisposition::Cleared => None,
    };
    let Some(newest) = newest
        .map(|candidate| &candidate.version)
        .filter(|version| !known(version) && !schedule.has_asked(version))
    else {
        return Vec::new();
    };
    versions
        .cooldown_candidates
        .entries()
        .iter()
        .map(|candidate| &candidate.version)
        .skip_while(|version| *version != newest)
        .filter(|version| !known(version))
        .collect()
}

/// Asks deps.dev about the versions each release-age verdict of one document rests on.
///
/// Every round judges each package, and each build a declaration names, against `findings`,
/// asks for its `latest`, then for the
/// version the verdict would name instead and the ones after it, in one request per round, until
/// nothing a verdict rests on is left to ask. Returns whether `findings` changed.
///
/// Afterwards every such version has a finding, or was asked about once, or its package's
/// lookahead is used up, or `deadline` passed; where none of the findings answers, the local
/// window decides. Nothing is asked while `freshness` is disabled.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use std::time::Duration;
///
/// use deps_core::cache::HttpCache;
/// use deps_core::deps_dev::DepsDevClient;
/// use deps_core::lsp_helpers::CachedVersionsMap;
/// use deps_core::test_util::{StubDependency, StubFormatter, stub_document, stub_parse_result};
/// use deps_core::{EcosystemId, FreshnessSettings, NetworkMode};
/// use deps_core::{GossipFindingsMap, GossipVersionLookup};
/// use deps_engine::classify::gossip::{Lookaheads, SettleDocument, settle_gossip_findings};
/// use tokio::time::Instant;
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// let client = Arc::new(DepsDevClient::new(Arc::new(HttpCache::new())));
/// let lookup = GossipVersionLookup::new(
///     EcosystemId::Npm,
///     &stub_parse_result(1),
///     &StubFormatter::<StubDependency>::default(),
///     NetworkMode::Online,
///     Some(&client),
/// )
/// .expect("a public dependency of a covered ecosystem");
///
/// let manifest = stub_document(stub_parse_result(1));
/// // Nothing is fetched yet, so no verdict rests on a version and nothing is asked.
/// let cached = CachedVersionsMap::new();
/// let (resolved, candidates) = Default::default();
/// let document = SettleDocument {
///     manifest: manifest.as_ref(),
///     cached_versions: &cached,
///     resolved_versions: &resolved,
///     resolved_version_candidates: &candidates,
/// };
/// let mut findings = GossipFindingsMap::new();
/// // Kept with the document's entries, so a later call asks about no version twice.
/// let mut lookaheads = Lookaheads::default();
///
/// let changed = settle_gossip_findings(
///     &lookup,
///     document,
///     FreshnessSettings::default(),
///     &mut findings,
///     &mut lookaheads,
///     Instant::now() + Duration::from_secs(1),
/// )
/// .await;
///
/// assert!(!changed);
/// assert!(findings.is_empty());
/// # }
/// ```
pub async fn settle_gossip_findings(
    lookup: &GossipVersionLookup,
    document: SettleDocument<'_>,
    freshness: FreshnessSettings,
    findings: &mut GossipFindingsMap,
    lookaheads: &mut Lookaheads,
    deadline: Instant,
) -> bool {
    if !freshness.is_enabled() {
        return false;
    }
    let native = native_cooldowns_by_name(document.manifest);
    let derived = derived_entries(document);
    let mut changed = false;
    while Instant::now() < deadline {
        let now = PublishTime::now();
        let version_data = VersionData::new(document.cached_versions, document.resolved_versions)
            .with_resolved_version_candidates(document.resolved_version_candidates)
            .with_now(now);
        // Builds of one package share its findings, so a version two of them rest on is one
        // question.
        let mut wanted = HashSet::new();
        let entries = document
            .cached_versions
            .iter()
            .flat_map(|(name, versions)| {
                let builds = versions
                    .judged_builds()
                    .map(move |(build, judged)| (name, Some(build), judged));
                std::iter::once((name, None, versions)).chain(builds)
            });
        let derived = derived
            .iter()
            .map(|((name, build), entry)| (name, Some(*build), entry));
        for (name, build, versions) in entries.chain(derived) {
            let gate = native
                .get(name)
                .map(|cooldown| NativeGate::for_name(cooldown, name, &version_data));
            let schedule = lookaheads.schedule(name, build);
            let order = unsettled(
                versions,
                name,
                freshness,
                findings,
                gate.as_ref(),
                now,
                schedule,
            );
            wanted.extend(
                schedule
                    .next(order)
                    .into_iter()
                    .map(|version| (name.clone(), version)),
            );
        }
        if wanted.is_empty() {
            break;
        }
        let wanted: Vec<_> = wanted.into_iter().collect();
        let found = lookup.fetch(&wanted, deadline).await;
        changed |= merge_gossip_findings(findings, found);
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn versions(range: std::ops::Range<u32>) -> Vec<ConcreteVersion> {
        range
            .map(|i| ConcreteVersion::new(format!("1.{i}.0")))
            .collect()
    }

    #[test]
    fn batches_grow_then_end_and_never_repeat_a_version() {
        let order = versions(0..200);
        let mut schedule = LookaheadSchedule::default();

        let sizes: Vec<usize> = std::iter::repeat_with(|| schedule.next(&order).len())
            .take(5)
            .collect();

        assert_eq!(sizes, [1, 8, 32, 100, 0]);
        assert!(schedule.has_asked(&order[LOOKAHEAD_REACH - 1]));
        assert!(!schedule.has_asked(&order[LOOKAHEAD_REACH]));
    }

    #[test]
    fn an_order_with_nothing_new_spends_no_batch() {
        let order = versions(0..3);
        let mut schedule = LookaheadSchedule::default();

        assert_eq!(schedule.next(&order[..1]).len(), 1);
        assert!(schedule.next(&order[..1]).is_empty());
        assert_eq!(schedule.next(&order), order[1..]);
    }
}
