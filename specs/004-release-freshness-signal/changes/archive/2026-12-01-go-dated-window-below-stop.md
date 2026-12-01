---
aliases:
  - Go dated window below the stop point
tags:
  - sdd
  - delta
  - ecosystem/go
created: 2026-12-01
status: archived
related:
  - "[[004-release-freshness-signal/spec|004 Release freshness signal]]"
---

# Delta: Go dated window below the stop point

> [!info] Scope
> Issue #2219 (user decision: keep the bounded window). Merged into [[004-release-freshness-signal/spec|004 Release freshness signal]] on 2026-12-01.

## ADDED

None.

## MODIFIED

### NFR-001 (Go amendment)

- **Old:** the walk stops at the first version older than the cooldown window.
- **New:** the walk stops after dating 4 further stable versions below that version (`DATED_BELOW_STOP`), within the existing 16-request cap and the time budget; a failed or cut lookup inside the window marks the rest of the window as not verified (`LookupCut`). At most 4 extra cached `.info` requests.

### Go lookup limits (callout)

- **Old:** a recent backport below the stop point stays undated and is not held.
- **New:** a backport within 4 stable versions below the stop point is dated and held. Residual limit: a backport more than 4 stable versions below stays undated; per-version actions still offer it, bulk writers do not write it. A registry-level "mark everything below the stop `LookupCut`" was rejected: it would hold every older release of every Go module, including versions in use.

## REMOVED

None.
