---
aliases:
  - Reusable Workflow Mutable Ref
tags:
  - sdd
  - spec
  - security
  - github-actions
created: 2026-12-06
status: implemented
related:
  - "[[constitution]]"
  - "[[031-github-actions-sha-pin-diagnostic/spec|GitHub Actions mutable-ref-pin diagnostic]]"
issue:
  - 2382
  - 2400
---

# Feature: Mutable-ref diagnostic for reusable-workflow calls

## 1. Overview

### Problem Statement

A job-level `uses: owner/repo/.github/workflows/x.yml@main` gets no `mutable-ref` finding, although the
called workflow can change under the same ref. [[031-github-actions-sha-pin-diagnostic/spec]] excluded
these calls because they have no version lookup. Mutability does not need one.

### Goal

Every remote reusable-workflow call not pinned to a full commit SHA is reported as `mutable-ref`, in the
LSP server and in `deps-cli check`.

### Out of Scope

- Step-level branch pins (`owner/repo@main`), which still get no finding
  ([[031-github-actions-sha-pin-diagnostic/spec]], branch pins deferred).
- Checking that the called workflow file exists at the tag `update` or a quick fix moves to.

Version lookup, SHA pinning and SHA-comment verification, first excluded here, are covered by FR-006
(issue #2400).

## 2. User Stories

### US-001: See mutable reusable-workflow refs

AS A maintainer of CI workflows
I WANT a finding when a job calls a reusable workflow by tag or branch
SO THAT I can pin it to a commit SHA

```
GIVEN a workflow with job-level `uses: org/repo/.github/workflows/ci.yml@main`
WHEN  diagnostics are generated or `deps-cli check` runs
THEN  one `mutable-ref` finding points at `main` and says the fix is a manual edit
```

### US-002: Keep reusable-workflow refs up to date

AS A maintainer of CI workflows
I WANT reusable-workflow calls versioned and pinned like step actions
SO THAT I do not maintain them by hand

```
GIVEN a job calling `org/repo/.github/workflows/ci.yml@v1` and a newer tag `v2` in `org/repo`
WHEN  `deps-cli check` or `deps-cli update` runs
THEN  the call is reported outdated and `update` rewrites its ref
```

## 3. Functional Requirements

### FR-001

WHEN a remote reusable-workflow call has a ref that is not a full commit SHA (tag or branch) THE SYSTEM
SHALL emit one mutable-ref-pin diagnostic anchored on the ref, with the same diagnostic code and
category as for step-level actions.

**Priority**: must

> [!note]
> Branch refs are included here although step-level branch pins are not flagged: the issue's case is
> `@main`, and a non-SHA ref is mutable without any registry confirmation.

### FR-002

WHEN the ref is a full commit SHA, with or without a trailing comment, or the call is local
(`./.github/workflows/x.yml`) THE SYSTEM SHALL NOT emit the diagnostic.

**Priority**: must

### FR-003

THE SYSTEM SHALL apply the existing `mutable_ref_pin_enabled` toggle and `mutable_ref_pin` severity to
this diagnostic.

**Priority**: must

### FR-004

THE SYSTEM SHALL mark the finding as a manual edit only when the ref is not a SHA-pinnable tag
(for example a branch, an abbreviated SHA, or a quoted or flow scalar), and SHALL NOT call a branch
ref a tag in its message.

> [!note]
> Tag shape is judged syntactically. Without a tag index (offline, or an inaccessible private host)
> the message does not say "manual edit" although no quick fix can be offered.

**Priority**: must

### FR-005

Superseded by FR-006 (#2400). The number is not reused.

### FR-006

THE SYSTEM SHALL resolve a remote reusable-workflow call against the tags of its host repository
exactly as a step action: registry and OSV lookups, outdated and unknown-ref findings, hover,
completion, inlay hints, code lens, `update` edits, the "Pin to commit SHA" quick fix, "pin all"
edits and SHA-comment verification. FR-001 and its wording stay specific to reusable workflows.

**Priority**: must

## 4. Non-Functional Requirements

### NFR-PERF-001

No request type beyond those of step actions; lookups for the same host repository share the tag
index.

### NFR-SEC-001

Ref text and name in the message are sanitized, truncated and redacted as for step-level findings.

## 5. Edge Cases

| Scenario | Expected Behavior |
|----------|-------------------|
| `@v1` or `@v1.2.3` | Finding (FR-001) |
| Quoted scalar | Finding, anchored inside the quotes |
| Abbreviated SHA | Finding (not a full commit SHA) |
| `--offline` | Mutable-ref finding still emitted (it needs no lookup) |
| `uses:` without `@`, or with an empty ref | Existing behaviour, unchanged |
| Escaped value that cannot be located | Reported as unsupported |
| Latest tag no longer contains the called file | Not checked; `update` still rewrites the ref |

## 6. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Tag- or branch-pinned remote reusable-workflow calls reported | 100% |
| SC-002 | Findings on SHA-pinned or local calls | 0 |

## 7. Agent Boundaries

### Always
- Reuse the shared mutable-ref-pin diagnostic builder.

### Ask First
- Extending the change to step-level branch pins or pre-commit.

### Never
- Fork a separate lookup or edit path for reusable workflows; they share the step-action machinery.

## 8. See Also

- [[MOC-specs]]
