---
aliases:
  - Report invalid GitHub Actions declarations
tags:
  - sdd
  - delta
  - ecosystem/github-actions
created: 2026-11-29
status: archived
related:
  - "[[014-github-actions-ecosystem/spec|014 GitHub Actions ecosystem]]"
---

# Delta: report invalid GitHub Actions declarations

> [!info] Scope
> Issues #2193 and #2204 (user-approved: all parsers). Merged into [[014-github-actions-ecosystem/spec|014 GitHub Actions ecosystem]] at spec sync (2026-11-29); PR pending.

## ADDED

### FR-015 (wrong-shaped entries)

A `jobs` value, a job's `steps` value or a step of the wrong YAML shape is reported the same way, as is a composite `action.yml` `runs.steps` value or step. Valid non-registry entries (`./local`, `docker://`, FR-003) stay unreported.

## MODIFIED

### FR-015

- **Old:** WHEN parsing a workflow file where an action reference is unparseable or the owner/repo is malformed THE SYSTEM SHALL log a warning and skip that reference gracefully (no diagnostic, no crash) — the workflow itself remains parseable
- **New:** WHEN parsing a workflow file where an action reference is unparseable or the owner/repo is malformed THE SYSTEM SHALL log a warning, skip that reference gracefully (no crash) and report it as an invalid declaration at the entry — the workflow itself remains parseable

### Edge case: action reference with a malformed `owner/repo`

- **Old:** Logged as a warning, skipped gracefully; workflow parsing continues
- **New:** Logged as a warning, skipped gracefully and reported as an invalid declaration at the entry; workflow parsing continues

### SC-008

- **Old:** Workflows with invalid action references or unreachable repositories do not prevent other actions in the same workflow from being processed; malformed actions log warnings and are skipped
- **New:** Workflows with invalid action references or unreachable repositories do not prevent other actions in the same workflow from being processed; malformed actions log warnings, are skipped and are reported as invalid declarations at the entry

## REMOVED

None.

## Deviations

- An entry whose span cannot be located in the source is skipped without a notice.
- Invalid-declaration notices mask credential tokens, including a bare one: a known token prefix whose body mixes upper case, lower case and digits.
- Across #2204: a JSON `null` section and a Composer `[]` section stay unreported.
- Maven plugin dependencies nested under a plugin are checked (no capability delta covers Maven).
- Follow-up: #2222.
