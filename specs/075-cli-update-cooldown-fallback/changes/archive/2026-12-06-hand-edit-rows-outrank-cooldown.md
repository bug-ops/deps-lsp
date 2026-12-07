---
tags:
  - sdd
  - delta
created: 2026-12-06
status: merged
issue: 2375
---

# Delta: permanent rewrite restrictions outrank a release-age hold

## MODIFIED

### Section 6 decision table, `Blocked` rows

- Old: a held `Unplannable(other)` latest reports `WithinFreshnessCooldown`.
- New: the same, except `EntityEncodedLiteral` and `AliasedSpecifier`, which report
  `NotSafelyEditable`, exit 1. `NonLiteralSpan` keeps `WithinFreshnessCooldown`.

### SC-001

- Old: held rows reduce to the previous outcome.
- New: the same, with the exception above.
