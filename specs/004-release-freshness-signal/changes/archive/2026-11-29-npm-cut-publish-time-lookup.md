---
aliases:
  - npm cut publish-time lookup fails closed
tags:
  - sdd
  - delta
  - ecosystem/npm
created: 2026-11-29
status: archived
related:
  - "[[004-release-freshness-signal/spec|004 Release freshness signal]]"
---

# Delta: npm cut publish-time lookup fails closed

> [!info] Scope
> Issue #2212. Merged into [[004-release-freshness-signal/spec|004 Release freshness signal]] at spec sync (2026-11-29).

## MODIFIED

### FR-005

- **Old:** WHEN a version's publish timestamp cannot be parsed or is absent from the registry response THE SYSTEM SHALL fall back to current pre-feature behavior for that version with no error surfaced to the user. This applies to registries that never offer a date for the version. WHEN a publish-date lookup the system started was cut (a failed or timed-out request, an answered `.info` whose `Time` cannot be parsed, the 16-request cap or the four-fifths `fetch_timeout` budget) THE SYSTEM SHALL instead fail closed for the versions left unchecked: the missing time is typed (`MissingPublishTime::LookupCut`), the cooldown blocks as `CooldownBlocker::PublishTimeUnknown`, bulk writes and "Update to <version>" actions do not write the version, and the diagnostic says the publish time could not be checked
- **New:** WHEN a version's publish timestamp cannot be parsed or is absent from the registry response THE SYSTEM SHALL fall back to current pre-feature behavior for that version with no error surfaced to the user. This applies to registries that never offer a date for the version. WHEN a publish-date lookup the system started was cut (a failed or timed-out request, an answered `.info` whose `Time` cannot be parsed, the 16-request cap or the four-fifths `fetch_timeout` budget) THE SYSTEM SHALL instead fail closed for the versions left unchecked: the missing time is typed (`MissingPublishTime::LookupCut`), the cooldown blocks as `CooldownBlocker::PublishTimeUnknown`, bulk writes and "Update to <version>" actions do not write the version, and the diagnostic says the publish time could not be checked. For npm (issue #2212) a full-document lookup is cut by the 32 MiB response size limit or a parse error (cached 1 h), or by a fetch error (HTTP status and offline mode included) or the 5 s timeout (cached 5 min); a cut lookup marks every version of the package, a successful response without a `time` entry marks none, and locked or exempt versions under a native window and an authoritative GOSSIP verdict under the freshness cooldown keep their own rules. User decision (#2212): a package whose full document exceeds 32 MiB is not updated while a window is active; size-independent publish times are follow-up work

### NFR-001

- **Old:** npm, NuGet, and Swift remain deferred under the original, unamended constraint.
- **New:** **Amended for npm:** npm is no longer deferred. With `freshness.enabled`, a package from a registry that is not workspace-declared also fetches the full package document (5 s timeout, derived dates cached 1 h); a native window fetches it as well ([[099-honor-native-package-manager-cooldown/spec|099]] NFR-004). A cut lookup fails closed (FR-005). NuGet and Swift remain deferred under the original, unamended constraint.

## Deviations

- Cache lifetime depends on the cut cause: 1 h for size limit and parse error, 5 min for fetch error, offline and timeout.
- Packages over 32 MiB are not updated while a window is active (user decision); size-independent publish times are follow-up work.
