---
aliases:
  - Cut lookup fails closed under a native window without freshness
tags:
  - sdd
  - delta
  - ecosystem/npm
created: 2026-11-29
status: archived
related:
  - "[[099-honor-native-package-manager-cooldown/spec|099 Native cooldown]]"
---

# Delta: cut lookup fails closed under a native window without freshness

> [!info] Scope
> Issue #2212, critic finding S2. Merged into [[099-honor-native-package-manager-cooldown/spec|099 Native cooldown]] at spec sync (2026-11-29).

## MODIFIED

### FR-005 note: cut publish-date lookup

- **Old:** "No publish time, so no window is applied" (FR-005, NFR-004) holds for registries that never offer dates. A version whose publish-date lookup was cut (`MissingPublishTime::LookupCut`) is not such a case: it fails closed as `CooldownBlocker::PublishTimeUnknown`. Bulk writes and "Update to <version>" actions do not write it, and the diagnostic says the publish time could not be checked (see [[004-release-freshness-signal/changes/archive/2026-11-29-go-publish-time-enrichment|the 004 delta]]).
- **New:** "No publish time, so no window is applied" (FR-005, NFR-004) holds for registries that never offer dates. A version whose publish-date lookup was cut (`MissingPublishTime::LookupCut`) is not such a case: it fails closed as `CooldownBlocker::PublishTimeUnknown`. Bulk writes and "Update to <version>" actions do not write it, and the diagnostic says the publish time could not be checked (see [[004-release-freshness-signal/changes/archive/2026-11-29-go-publish-time-enrichment|the 004 delta]]). This holds with the freshness cooldown disabled too: under a native window, a `latest` (or update target) whose lookup was cut is blocked unless the version is locked or exempt, for the "Update N outdated" lens, `deps-cli update`, "Update to <version>" actions and diagnostics; a security fix keeps its target and its title says the publish time could not be checked. Hover stays advisory and says nothing. npm cut causes and cache lifetimes are in [[004-release-freshness-signal/spec|004]] FR-005.

## Deviations

None.
