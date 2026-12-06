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
issue: 2382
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

To be filed as a follow-up issue:

- Version lookup for reusable workflows: outdated, unknown-ref, yanked and vulnerability findings,
  inlay hints, completion, code lens, `update` edits.
- "Pin to commit SHA" quick fix and "pin all" edits for reusable-workflow calls.
- SHA-comment verification for SHA-pinned reusable-workflow calls.
- Step-level branch pins (`owner/repo@main`), which still get no finding
  ([[031-github-actions-sha-pin-diagnostic/spec]], branch pins deferred).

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

THE SYSTEM SHALL mark the finding as a manual edit and SHALL NOT call a branch ref a tag in its message.

**Priority**: must

### FR-005

THE SYSTEM SHALL keep reusable-workflow calls non-resolvable: no registry or OSV request, and no change
to their hover, completion, inlay hints, code actions, code lens or `update` behaviour.

**Priority**: must

## 4. Non-Functional Requirements

### NFR-PERF-001

Zero new network requests.

### NFR-SEC-001

Ref text and name in the message are sanitized, truncated and redacted as for step-level findings.

## 5. Edge Cases

| Scenario | Expected Behavior |
|----------|-------------------|
| `@v1` or `@v1.2.3` | Finding (FR-001) |
| Quoted scalar | Finding, anchored inside the quotes |
| Abbreviated SHA | Finding (not a full commit SHA) |
| `--offline` | Finding still emitted (no lookup involved) |
| `uses:` without `@`, or with an empty ref | Existing behaviour, unchanged |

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
- Add a version lookup or an automated edit for reusable workflows.

## 8. See Also

- [[MOC-specs]]
