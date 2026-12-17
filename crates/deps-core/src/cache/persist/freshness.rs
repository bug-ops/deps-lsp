//! Age classification of entries restored from disk (spec 051).
//!
//! Pure and total: every verdict is derived from a file's last-validation
//! time and an explicit `now`, so the rules are testable without a clock.
//! The window and the age cap are private and not configurable.

use super::key::{PageNumber, PageRole, PersistKey};
use std::time::{Duration, SystemTime};

/// Age below which a restored entry is served without any request.
const RESTORED_FRESHNESS_WINDOW: Duration = Duration::from_mins(10);

/// Age at which a persisted entry is no longer usable at all.
const MAX_PERSISTED_AGE: Duration = Duration::from_hours(168);

/// Largest tolerated gap between a file time and a `now` that is behind it.
const FUTURE_SKEW_TOLERANCE: Duration = Duration::from_mins(1);

/// The instant an entry was last validated against the registry.
///
/// Taken from the modification time of the entry file, so a restamp after a
/// `304` extends freshness without rewriting the body.
///
/// This relies on the filesystem keeping a modification time it is given.
/// Measured (#2241, #2254, #2255, #2258) with all servers in Docker on one
/// host: Samba 4.15.13, 4.17.12, 4.19.5, 4.22.11, 4.23.8 and 4.25.1, and
/// `knfsd` on the `7.0.14-linuxkit` kernel. "Exact" below means within 100 ns
/// on SMB and 0 ns on NFS.
///
/// Linux clients of that kernel:
///
/// - NFSv3 and NFSv4.2, with default attributes, `noac`, `actimeo=0` and
///   `actimeo=600`: new entries and restamps are exact, and a second client that
///   opens the file sees a restamp at once. A plain `stat` there can show the
///   previous stamp until its attribute cache expires.
/// - SMB 3.1.1 (all Samba versions above, with and without `nostrictsync`; on
///   4.22.11 also `seal`, `closetimeo=0`, `nolease`, `cache=loose` and
///   `actimeo=60`): new entries and restamps are exact on the writing client
///   and the server.
/// - SMB 3.0 and 2.1 on 4.22.11, with and without `nostrictsync`: new entries
///   are exact on the writing client, and no old write time was observed on the
///   server or a second client while rewriting. Restamps without `nostrictsync`
///   are exact on the writing client and the server. New entries also held this
///   way on 3.1.1 with `actimeo=0`, `cache=none`, `closetimeo=30` and
///   `nostrictsync,closetimeo=30`.
/// - SMB, second client after a restamp: it can read the previous stamp for a
///   while (until idle for longer than `closetimeo`, default 1 s; about a
///   minute with `cache=loose` or `actimeo=60`), and re-opening every 50 ms
///   kept it for over 90 s. The stale value is older, so it costs a
///   revalidation and never extends freshness.
/// - SMB with default mount modes: the disk tier disables itself.
///
/// macOS 27.2 (arm64) `smbfs`, SMB 3.1.1 against all those Samba versions and
/// 3.0 and 2.1 against 4.22.11: new entries and restamps are exact on the client
/// and the server. It rejects `F_FULLFSYNC` (`ENOTSUP`), so a new entry is
/// flushed with a plain `fsync`. With default mount modes the tier stays on:
/// the client shows its own directories as `0700` while the server has wider
/// modes.
///
/// Not measured (#2264): Windows SMB clients, macOS NFS clients, NAS
/// appliances, Windows Server, macOS servers, Samba 4.13 and older, other
/// kernels and macOS releases, Kerberos, real networks and real clock skew
/// between hosts.
///
/// A new entry is flushed, closed, renamed to a second temp name, stamped there
/// and renamed into place. The stamp itself is not flushed: after a crash the
/// file may carry its write time instead.
///
/// Set `cache.persistence = "memory"` on any network setup not measured above.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cache) struct ValidatedAt(SystemTime);

impl ValidatedAt {
    /// Wraps a validation instant.
    #[must_use]
    pub(super) const fn new(at: SystemTime) -> Self {
        Self(at)
    }

    /// The wrapped time, for reporting when a restored body was last validated.
    #[must_use]
    pub(in crate::cache) const fn system_time(self) -> SystemTime {
        self.0
    }

    /// The wrapped instant.
    #[must_use]
    pub(super) const fn time(self) -> SystemTime {
        self.0
    }
}

/// How a persisted entry may be used at a given instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DiskFreshness {
    /// Serve without a request.
    Fresh,
    /// Usable, but validate first when online; serve as-is when offline.
    Revalidate,
    /// Older than the age cap; discard.
    Expired,
    /// Stamped further ahead of `now` than clock skew explains; discard.
    FromFuture,
}

/// Classifies one entry by age alone.
///
/// `Fresh` needs `0 <= age < 10 min`. An age of at least 7 days is `Expired`.
/// A stamp up to 60 s ahead of `now` is clock skew and yields `Revalidate`,
/// never `Fresh`; anything further ahead is `FromFuture`. A backward clock
/// jump therefore cannot make an old entry `Fresh`.
///
/// # Examples
///
/// ```ignore
/// let now = SystemTime::now();
/// assert_eq!(classify(ValidatedAt::new(now), now), DiskFreshness::Fresh);
/// ```
#[must_use]
pub(super) fn classify(validated_at: ValidatedAt, now: SystemTime) -> DiskFreshness {
    match now.duration_since(validated_at.0) {
        Ok(age) if age < RESTORED_FRESHNESS_WINDOW => DiskFreshness::Fresh,
        Ok(age) if age < MAX_PERSISTED_AGE => DiskFreshness::Revalidate,
        Ok(_) => DiskFreshness::Expired,
        Err(ahead) if ahead.duration() <= FUTURE_SKEW_TOLERANCE => DiskFreshness::Revalidate,
        Err(_) => DiskFreshness::FromFuture,
    }
}

/// An entry decoded from disk: its key and last-validation instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Restored {
    key: PersistKey,
    validated_at: ValidatedAt,
}

impl Restored {
    /// Pairs a decoded key with its validation instant.
    #[must_use]
    pub(super) const fn new(key: PersistKey, validated_at: ValidatedAt) -> Self {
        Self { key, validated_at }
    }
}

/// Classifies a restored entry, anchoring listing pages to page 1.
///
/// A `ListingPage` above page 1 may be `Fresh` only when page 1 is present,
/// itself `Fresh`, and not newer than this entry; otherwise the pages could
/// come from different snapshots of the listing, so it is capped at
/// `Revalidate`. `Standalone` entries, page 1 and keys without `page` use
/// [`classify`] alone. `Expired` and `FromFuture` verdicts are kept.
///
/// # Examples
///
/// ```ignore
/// // Page 2 with no page-1 anchor is never served without validation.
/// assert_eq!(classify_restored(&page2, None, now), DiskFreshness::Revalidate);
/// ```
#[must_use]
pub(super) fn classify_restored(
    entry: &Restored,
    page1: Option<&Restored>,
    now: SystemTime,
) -> DiskFreshness {
    let own = classify(entry.validated_at, now);
    if own != DiskFreshness::Fresh || !is_listing_page_above_one(&entry.key) {
        return own;
    }
    let anchored = page1.is_some_and(|anchor| {
        classify(anchor.validated_at, now) == DiskFreshness::Fresh
            && entry.validated_at.0 >= anchor.validated_at.0
    });
    if anchored {
        DiskFreshness::Fresh
    } else {
        DiskFreshness::Revalidate
    }
}

fn is_listing_page_above_one(key: &PersistKey) -> bool {
    key.page_role() == Some(PageRole::ListingPage)
        && key
            .page()
            .is_some_and(|page| Some(page) != PageNumber::new(1))
}
