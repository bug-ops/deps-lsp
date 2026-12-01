---
aliases:
  - NuGet and Swift publish times
tags:
  - sdd
  - delta
  - ecosystem/nuget
  - ecosystem/swift
created: 2026-12-01
status: archived
related:
  - "[[004-release-freshness-signal/spec|004 Release freshness signal]]"
---

# Delta: NuGet and Swift publish times

> [!info] Scope
> Issue #2236. Documents code that already shipped; merged into [[004-release-freshness-signal/spec|004 Release freshness signal]] on 2026-12-01.

## ADDED

None.

## MODIFIED

### NFR-001 (NuGet and Swift)

- **Old:** NuGet and Swift remain deferred under the original, unamended constraint.
- **New:** Amended for NuGet and Swift: NuGet adds one registration-index GET (concurrent with the flat-container fetch) plus at most 2 external pages; Swift adds one GitHub `/releases` GET (needs `GITHUB_TOKEN`, 15 min memo) on the tags route, and per-release `publishedAt` lookups for the newest 8 non-yanked releases on the SE-0292 route. Failures degrade to no date.

### SC-001

- **Old:** The four deferred ecosystems are expected to show no freshness line.
- **New:** npm, NuGet and Swift show a freshness line where a date was obtained; a missing line is SC-003 degradation.

## REMOVED

None.
