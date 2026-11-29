---
aliases:
  - Report invalid GitLab CI declarations
tags:
  - sdd
  - delta
  - ecosystem/gitlab-ci
created: 2026-11-29
status: archived
related:
  - "[[030-gitlab-ci-ecosystem/spec|030 GitLab CI ecosystem]]"
---

# Delta: report invalid GitLab CI declarations

> [!info] Scope
> Issues #2193 and #2204 (user-approved: all parsers). Merged into [[030-gitlab-ci-ecosystem/spec|030 GitLab CI ecosystem]] at spec sync (2026-11-29); PR pending.

## ADDED

### FR-015 (wrong-shaped `include`)

An `include` value of the wrong YAML shape is reported the same way.

### FR-015 (CI/CD variables)

A malformed `project:`/`component:` value containing `$` stays unreported only where variable expansion could repair it. It is still reported when the defect lies in text no variable can repair:

- the value contains whitespace;
- a `component:` value has an empty version after its last `@`;
- a `component:` value has no `@` and literal text follows its last variable reference.

## MODIFIED

### FR-015

- **Old:** WHEN parsing a GitLab CI file where an include entry is unparseable or the `project:`/`component:` path is malformed THE SYSTEM SHALL log a warning and skip that reference gracefully
- **New:** WHEN parsing a GitLab CI file where an include entry is unparseable or the `project:`/`component:` path is malformed THE SYSTEM SHALL log a warning, skip that reference gracefully and report it as an invalid declaration at the entry

### Edge case: malformed `project:`/`component:` path

- **Old:** Logged as a warning, skipped gracefully; file parsing continues
- **New:** Logged as a warning, skipped gracefully and reported as an invalid declaration at the entry; file parsing continues

## REMOVED

None. `template:`, `remote:` and `local:` includes stay unreported (FR-003).

## Deviations

- The `$` exemption is narrowed to values a variable could repair (user-approved).
- An entry whose span cannot be located in the source is skipped without a notice.
- Invalid-declaration notices mask credential tokens, including a bare one: a known token prefix whose body mixes upper case, lower case and digits.
- Follow-up for unlocatable spans: #2218.
