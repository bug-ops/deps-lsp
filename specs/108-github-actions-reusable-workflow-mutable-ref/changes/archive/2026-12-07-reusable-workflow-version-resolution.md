---
tags:
  - sdd
  - delta
created: 2026-12-07
status: merged
issue: 2400
---

# Delta: reusable-workflow calls are resolved like step actions

## ADDED

- US-002 and FR-006: version lookup, edits, SHA pinning and SHA-comment verification.
- Edge cases: unlocatable escaped value; target tag without the called file.

## MODIFIED

### FR-004

- Old: the finding is always marked as a manual edit.
- New: manual edit only when the ref is not a SHA-pinnable tag.

### NFR-PERF-001

- Old: zero new network requests.
- New: no request type beyond those of step actions.

### "Never" boundary

- Old: add a version lookup or an automated edit for reusable workflows.
- New: fork a separate lookup or edit path for reusable workflows.

### Out of Scope

- Old: version lookup, SHA-pin quick fix and "pin all", SHA-comment verification (follow-up).
- New: those three are in scope; file existence at the target tag is out of scope.

## REMOVED

- FR-005 (reusable-workflow calls stay non-resolvable).

## Deviations

- `update` may move a call to a tag that lacks the called file; the issue asks for step-action parity.
- The "manual edit" wording is not gated on registry confirmation of the tag.
