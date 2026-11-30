---
aliases:
  - network filesystem mtime measurement
tags:
  - sdd
  - delta
  - cache
created: 2026-11-30
status: archived
related:
  - "[[051-disk-persistent-registry-cache/spec|051 Disk-persistent registry cache]]"
---

# Delta: network filesystem mtime measurement

> [!info] Scope
> Issue #2241. Merged into [[051-disk-persistent-registry-cache/spec|051 Disk-persistent registry cache]] at spec sync (2026-11-30). Measurement only, no behaviour change.

## ADDED

The "Network filesystems (#2241)" section of the spec.

## MODIFIED

- D-1 and the concurrency row of the plan: the stamp on network filesystems changes from "not verified" to the measured result.

## REMOVED

None.

## Deviations

- One SMB variant with `dir_mode=0700,file_mode=0600` was added, because default modes never open the disk tier.
