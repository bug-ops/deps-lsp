---
aliases:
  - Report invalid pre-commit declarations
tags:
  - sdd
  - delta
  - ecosystem/precommit
created: 2026-11-29
status: archived
related:
  - "[[044-precommit-hooks-ecosystem/spec|044 pre-commit hooks ecosystem]]"
---

# Delta: report invalid pre-commit declarations

> [!info] Scope
> Issues #2193 and #2204 (user-approved: all parsers). Merged into [[044-precommit-hooks-ecosystem/spec|044 pre-commit hooks ecosystem]] at spec sync (2026-11-29); PR pending.

## ADDED

None.

## MODIFIED

### FR-014

- **Old:** WHEN parsing a `repos:` entry that is malformed (missing `repo:` or `rev:`, wrong YAML shape) THE SYSTEM SHALL log a warning and skip that entry gracefully — the rest of the file remains parseable
- **New:** WHEN parsing a `repos:` entry that is malformed (missing `repo:` or `rev:`, wrong YAML shape) THE SYSTEM SHALL log a warning, skip that entry gracefully and report it as an invalid declaration at the entry — the rest of the file remains parseable. A `repos:` value or entry of the wrong YAML shape is reported the same way

### Edge case: malformed `repos:` entry

- **Old:** Logged as a warning, entry skipped, rest of file parses normally (FR-014)
- **New:** Logged as a warning, entry skipped and reported as an invalid declaration at the entry, rest of file parses normally (FR-014)

### Resolved decision: malformed entries

- **Old:** **Malformed entries.** A missing or non-string `repo`/`rev` is skipped with a warn log (FR-014).
- **New:** **Malformed entries.** A missing, empty or non-string `repo`/`rev` is skipped with a warn log and reported as an invalid declaration at the entry (FR-014).

## REMOVED

None. FR-004 is unchanged: non-GitHub, `local` and `meta` repositories stay unreported.

## Deviations

- An entry whose span cannot be located in the source is skipped without a notice.
- Invalid-declaration notices mask credential tokens, including a bare one: a known token prefix whose body mixes upper case, lower case and digits.
