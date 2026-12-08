---
tags:
  - sdd
  - delta
created: 2026-12-08
status: merged
issue:
  - 2422
---

# Delta: called-path check for older update targets

## ADDED

- FR-009: older-target window when the latest release lacks the path; exact write targets checked by
  `deps-cli update`.

## MODIFIED

### FR-008

- Old: the check applies to the tag an update to the latest release would write.
- New: it applies to any target checked under FR-008 or FR-009, for writes and offers.

### NFR-PERF-001

- Old: contents requests come from FR-008.
- New: from FR-008 and FR-009.

### Out of Scope

- Old: checking targets other than the latest release.
- New: older tags in the editor while latest has the path, and tags outside the window.

## Deviations

- Older tags stay unchecked in the editor when the latest release has the path (accepted by the user).
