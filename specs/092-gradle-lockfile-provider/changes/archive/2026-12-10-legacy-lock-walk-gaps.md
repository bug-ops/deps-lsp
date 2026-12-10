---
tags:
  - sdd
  - delta
created: 2026-12-10
status: implemented
issue:
  - 2544
---

# Delta: surface Gradle legacy dependency-locks walk gaps (#2544)

## ADDED

- `LockfileLocation { path, gaps }` and defaulted `LockFileProvider::locate_lockfile_with_gaps` in
  `crates/deps-core/src/lockfile.rs`.
- `LockfileOutcome { load, gaps }` and `load_resolved_versions_with_gaps` in
  `crates/deps-engine/src/classify/resolved.rs`, returning `LockfileLoad::Failed` when `path.is_none() && !gaps.is_empty()`.
- FR-015: `deps-cli check` sets `LockPresence::Found`, populates `ManifestCheckResult::walk_gaps`, and
  prints stderr warnings; `deps-cli update --lockfile regenerate` warns on stderr and fails closed with
  `RegenerationError::LockfileUnreadable`; `deps-lsp` warns via `WalkGaps::warn` on initial and reparse
  lock discovery without altering diagnostics.

## MODIFIED

### FR-003

- Old: failed or capped `gradle/dependency-locks/` scans could return `None` with no surfaced signal.
- New: `locate_lockfile_with_gaps` returns `LockfileLocation { path, gaps }` so consumers handle `WalkGaps` explicitly.

### NFR-003

- Old: no changes to `deps-core::lockfile` signatures.
- New: uses the additive, defaulted `LockFileProvider::locate_lockfile_with_gaps` and `LockfileLocation` in `deps-core::lockfile`.
