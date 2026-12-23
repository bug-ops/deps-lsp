---
tags:
  - sdd
  - delta
  - cross-ecosystem
created: 2026-12-23
status: merged
related:
  - "[[098-update-keeps-bundler-composer-constraint-operator/spec|spec]]"
---

# Delta: recognised-requirement gate (#2506)

Changes to [[098-update-keeps-bundler-composer-constraint-operator/spec|spec 098]].

## ADDED

- FR-019 to FR-021 and the per-ecosystem recogniser table: section "Recognised-requirement gate (#2506)".

## Deviations

- Cargo, Swift, Bundler, npm, Deno and Dart use their own rules instead of the shared operator union, which accepts foreign operators (implementation review).
- Composer accepts a separate or bare `@flag`.
- Gradle recognises the three `latest.*` statuses (existing behaviour #1602).
- A `*` row for Bundler moved from rewritten to refused (invalid RubyGems syntax).
