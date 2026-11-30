---
aliases:
  - Pin ahead of the latest release is kept
tags:
  - sdd
  - delta
  - cli
  - cross-ecosystem
created: 2026-11-30
status: archived
related:
  - "[[068-cli-update-subcommand/spec|068 deps-cli update]]"
---

# Delta: Pin ahead of the latest release is kept

> [!info] Scope
> Issue #2233. Merged into [[068-cli-update-subcommand/spec|068 deps-cli update]] at spec sync (2026-11-30); PR #2248.

## ADDED

### Pin ahead of the latest release

A version pin ahead of the registry's latest release (for example a PyPI `.dev` or `rc`, an npm or Cargo pre-release, or a Go pseudo-version newer than the latest tag) SHALL NOT be reported outdated and SHALL NOT be rewritten to an older version, unless the pinned version is yanked; a yanked pin is offered the latest release even though it is older. This applies to diagnostics, inlay hints, "Update to" actions, update lenses and `deps-cli update`. "Update to" for such a pin lists only releases newer than the pin.

## MODIFIED

None.

## REMOVED

None.
