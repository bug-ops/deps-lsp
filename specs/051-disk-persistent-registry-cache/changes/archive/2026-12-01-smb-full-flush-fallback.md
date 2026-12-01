---
aliases:
  - SMB full flush fallback
tags:
  - sdd
  - delta
  - cache
created: 2026-12-01
status: archived
related:
  - "[[051-disk-persistent-registry-cache/spec|051 Disk-persistent registry cache]]"
---

# Delta: full flush fallback and network filesystem measurements

> [!info] Scope
> Issues #2258, #2259. Merged into [[051-disk-persistent-registry-cache/spec|051 Disk-persistent registry cache]] at spec sync (2026-12-01).

## ADDED

- Edge case: when `F_FULLFSYNC` returns `ENOTSUP`, the atomic writer flushes with a plain `fsync` and continues.

## MODIFIED

- FR-012. Old: a full write writes and flushes a temp file. New: where the full flush is unsupported it uses a plain `fsync`; the flush is never skipped and its failure fails the write.
- FR-015 and the ENOSPC edge case. Old: persistent write failures are `StorageFull`, `QuotaExceeded`, `ReadOnlyFilesystem`. New: also `Unsupported`, which on Apple includes the raw `ENOTSUP` errno.
- NFR-005. Old: std-only filesystem code. New: except the Apple `fsync` through the workspace `rustix` crate.
- NFR-006 and the plan's dependency compliance row. Old: no new dependency. New: the same Apple-only `rustix` exception, suggested by #2258.
- "Network filesystems" section. Old: macOS SMB cannot write new entries; use `memory` there and on unmeasured setups. New: measured results of #2259; use `memory` on unmeasured setups (#2264).
- Backend revisit trigger (f), the plan's concurrency text and `write_atomic_bytes_with` contract, and the T009 breaker criterion follow the same result.

## REMOVED

None.

## Deviations

- The errno is matched raw (`raw_os_error() == ENOTSUP`) on Apple in addition to `ErrorKind::Unsupported`: rustc 1.98 (the MSRV) maps it to `Uncategorized`.
- `rustix` (already a workspace dependency, no new package in `Cargo.lock`) is added to deps-core for Apple targets only, for a safe `fsync(2)`.
- Off Apple the fallback call is `sync_all` again, so an unsupported flush is retried once before it fails.
- The breaker for a rejected plain `fsync` was not exercised live (unit tests only).
- A full macOS SMB share reports `ENXIO`, not `ENOSPC`, so the breaker does not trip and no warning is logged; not fixed here, tracked in #2265.
- Samba 4.13 and real kernel clock skew were not measured; unmeasured environments are tracked in #2264.
