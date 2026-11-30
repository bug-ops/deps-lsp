---
aliases:
  - npm publish times for large packuments
tags:
  - sdd
  - delta
  - ecosystem/npm
created: 2026-11-30
status: archived
related:
  - "[[004-release-freshness-signal/spec|004 Release freshness signal]]"
---

# Delta: npm publish times for large packuments

> [!info] Scope
> Issues #2227 and #2228. Merged into [[004-release-freshness-signal/spec|004 Release freshness signal]] at spec sync (2026-11-30); PR #2248.

## ADDED

### npm publish-time limits (FR-005, NFR-001)

Slow links can cut `next` or `vite` (raise `cache.fetch_timeout_secs`; at 10 Mbit `next` kept publish times in 5 of 10 runs); a one-shot CLI drops a running download; six hung downloads on one registry delay its other lookups by up to 30 s and two such registries can fill all 8 slots; the editor shows late dates only at the next fetch.

## MODIFIED

### FR-005 (npm sentences)

- **Old:** For npm (issue #2212) a full-document lookup is cut by the 32 MiB response size limit or a parse error (cached 1 h), or by a fetch error (HTTP status and offline mode included) or the 5 s timeout (cached 5 min); a cut lookup marks every version of the package, a successful response without a `time` entry marks none, and locked or exempt versions under a native window and an authoritative GOSSIP verdict under the freshness cooldown keep their own rules. User decision (#2212): a package whose full document exceeds 32 MiB is not updated while a window is active; size-independent publish times are follow-up work
- **New:** For npm (issues #2212, #2227) a lookup of the full package document is cut by the response size limit (96 MiB, origin-pinned, for the public registry; 32 MiB for trusted and workspace-declared registries), by a redirect off the pinned origin or a parse error (cached 1 h), or by any other fetch error (HTTP status and offline mode included) or the 30 s download deadline (cached 5 min). A caller that stops waiting before the download ends reports the publish time as not checked without caching that verdict. A cut lookup marks every version of the package, a successful response without a `time` entry marks none, and locked or exempt versions under a native window and an authoritative GOSSIP verdict under the freshness cooldown keep their own rules. A lost publish time is honoured per version, also by deprecated-target steering and by the notes of `update --security-only` (#2228). User decision (#2212), with the limit raised by #2227: a package whose full document exceeds the limit of its registry is not updated while a window is active; size-independent publish times are follow-up work (declared registries: #2240)

### NFR-001 (npm amendment)

- **Old:** **Amended for npm:** npm is no longer deferred. With `freshness.enabled`, a package from a registry that is not workspace-declared also fetches the full package document (5 s timeout, derived dates cached 1 h); a native window fetches it as well ([[099-honor-native-package-manager-cooldown/spec|099]] NFR-004). A cut lookup fails closed (FR-005). NuGet and Swift remain deferred under the original, unamended constraint.
- **New:** **Amended for npm (issues #2212, #2227):** npm is no longer deferred. With `freshness.enabled`, a package from a registry that is not workspace-declared also fetches the full package document (a native window fetches it as well, [[099-honor-native-package-manager-cooldown/spec|099]] NFR-004), derived dates cached 1 h. The download is a detached single flight per package with a 30 s deadline: at most 8 downloads run process-wide and at most 6 per registry instance. A caller waits until just before its fetch timeout (`FetchDeadline::return_by`; 5 s without a deadline), and a download that finishes later serves the next lookup. A cut lookup fails closed (FR-005). NuGet and Swift remain deferred under the original, unamended constraint.

## REMOVED

None.

## Deviations

- The per-registry bound of 6 was added so one registry cannot take every download slot (architect approved); cancelling a download under pressure was rejected.
- `PackageVersions::publish_times` is `Arc<[ReleaseAge]>` (breaking).
- Follow-up: #2240 (declared registries stay at 32 MiB).
