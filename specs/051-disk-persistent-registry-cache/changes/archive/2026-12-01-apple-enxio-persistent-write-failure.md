---
aliases:
  - Apple ENXIO persistent write failure
tags:
  - sdd
  - delta
created: 2026-12-01
status: archived
related:
  - "[[051-disk-persistent-registry-cache/spec|051 Disk persistent registry cache]]"
---

# Delta: Apple ENXIO counts as a persistent write failure

> [!info] Scope
> Issue #2265 (user decision). Merged into [[051-disk-persistent-registry-cache/spec|051]] on 2026-12-01.

## ADDED

None.

## MODIFIED

### FR-015

- **Old:** persistent write failures are `StorageFull`, `QuotaExceeded`, `ReadOnlyFilesystem`, `Unsupported` (Apple `ENOTSUP` included); a full macOS SMB share reports `ENXIO`, counted as transient, so the tier stays on.
- **New:** on Apple targets raw `ENXIO` is also persistent; 8 consecutive failures disable the tier for the session. Trade-off: a vanished device that stays gone for the whole budget disables it too.

### Edge case: ENOSPC row

- **Old:** known limitation, `ENXIO` transient, nothing warned.
- **New:** `ENXIO` on Apple counts like ENOSPC.

## REMOVED

None.
