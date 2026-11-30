---
aliases:
  - SMB stamp order
tags:
  - sdd
  - delta
  - cache
created: 2026-11-30
status: archived
related:
  - "[[051-disk-persistent-registry-cache/spec|051 Disk-persistent registry cache]]"
---

# Delta: SMB stamp order and single announcement

> [!info] Scope
> Issues #2254, #2255, #2244. Merged into [[051-disk-persistent-registry-cache/spec|051 Disk-persistent registry cache]] at spec sync (2026-11-30).

## ADDED

None.

## MODIFIED

- FR-012. Old: a full write has mtime equal to `validated_at`. New: additionally, the temp file is flushed, closed, renamed to a second temp name, stamped there and renamed onto the target, with no flush after the stamp; both temp names are removed on failure; after a crash the file may carry its write time.
- FR-015. Old: both messages are once per disk tier instance. New: the `info!` is once per process and target; the `warn!` is stated as once per disk tier instance (or per failed directory resolution), matching the code.
- "Network filesystems" section. Old: the stamp of a new SMB entry is replaced by the server's write time; use `memory` on SMB. New: exact on the measured Linux SMB setups, including `nostrictsync`; use `memory` on macOS SMB and unmeasured setups.
- Backend revisit trigger (f), the concurrency text and the `write_atomic_bytes_with` contract of the plan follow the same result.

## REMOVED

None.

## Deviations

- The T008 deviation (announcement once per disk tier instance) is resolved.
- User decision: `nostrictsync` is fixed in the same PR, with the two-rename write order.
- User-approved: a private `StagedFile` trait in `fs_probe`, a test seam that models a filesystem replacing the modification time.
- User-approved: a private `StagingFs` trait beside it, a test seam for the rename, reopen and remove steps with the same rationale.
- NFSv3 and NFSv4.2 new entries were re-measured with the two-rename order with default options only (delta 0).
- The macOS NFS client is unmeasured: the mount attempt was blocked by the test harness permission classifier before `mount_nfs` ran (#2259).
- Not re-measured with the two-rename order: NFS with `noac` or `actimeo`, macOS `smbfs`, and SMB `cache=loose`, `actimeo=60`, `closetimeo=0`, `nolease`, `seal` (#2259).
- macOS `smbfs` writes still fail with `ENOTSUP`; not addressed by this change (#2258).
