---
tags:
  - sdd
  - delta
created: 2026-12-07
status: merged
issue: 2402
---

# Delta: a non-literal span outranks a release-age hold

## MODIFIED

### Section 6 exception callout

- Old: only `EntityEncodedLiteral` and `AliasedSpecifier` outrank the hold; `NonLiteralSpan` keeps
  `WithinFreshnessCooldown`.
- New: `NonLiteralSpan` outranks it too, so every literal-span defect reports `NotSafelyEditable`,
  exit 1.

### Section 6 decision table, last row

- Old: example "placeholder/unsatisfiable span" for a fallback blocked by a non-OSV reason.
- New: the example is removed; a span defect can no longer reach a `Blocked` row.

### SC-001

- Old: a held `NonLiteralSpan` row keeps the cooldown reason.
- New: it reports `NotSafelyEditable`, exit 1; the regression test is renamed to
  `test_plan_updates_non_literal_span_within_cooldown_reports_the_span_not_the_hold`.
