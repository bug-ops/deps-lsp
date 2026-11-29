---
aliases:
  - Go publish-time enrichment on the public proxy
tags:
  - sdd
  - delta
  - ecosystem/go
created: 2026-11-29
status: archived
related:
  - "[[004-release-freshness-signal/spec|004 Release freshness signal]]"
---

# Delta: go publish-time enrichment on the public proxy

> [!info] Scope
> Issue #2203 (public route only, user-approved). Merged into [[004-release-freshness-signal/spec|004 Release freshness signal]] at spec sync (2026-11-29); PR pending.

## ADDED

### NFR-001 limitation: Go publish time is author-controlled

> [!warning] Limitation (security audit F1)
> The `Time` returned by the Go proxy `/@v/{version}.info` is the VCS committer date, which the release author sets. A backdated release therefore appears older than it is and is not held by the cooldown.

## MODIFIED

### NFR-001

- **Old:** Parsing and exposing the publish timestamp MUST NOT add any network round trip, nor enlarge any existing request/response, for the six ecosystems whose timestamp is already on the wire (Cargo, PyPI, Composer, Bundler, Dart, Go-partial). This constraint **defined** v1 scope, deferring the four ecosystems whose timestamp is not already on the wire (npm, Maven/Gradle, NuGet, Swift) rather than making them more expensive. **Amended for Maven/Gradle (issues #221, #225):** after live probing found no zero-cost data source (see `plan-maven-gradle.md` §1), the team accepted a scoped, documented, opt-out-able exception for Maven/Gradle specifically — `freshness.enabled` (default `true`) issues one extra conditional GET per hover/completion to the CDN host already serving `maven-metadata.xml` (~130–170ms cold, a 304 on repeat; document-open/diagnostics untouched), with `freshness.enabled: false` restoring the original zero-extra-request behavior. npm, NuGet, and Swift remain deferred under the original, unamended constraint. No observable hover/completion latency regression for the six ecosystems this constraint still applies to unmodified
- **New:** Parsing and exposing the publish timestamp MUST NOT add any network round trip, nor enlarge any existing request/response, for the six ecosystems whose timestamp is already on the wire (Cargo, PyPI, Composer, Bundler, Dart, Go-partial (public-proxy exception below)). This constraint **defined** v1 scope, deferring the four ecosystems whose timestamp is not already on the wire (npm, Maven/Gradle, NuGet, Swift) rather than making them more expensive. **Amended for Maven/Gradle (issues #221, #225):** after live probing found no zero-cost data source (see `plan-maven-gradle.md` §1), the team accepted a scoped, documented, opt-out-able exception for Maven/Gradle specifically — `freshness.enabled` (default `true`) issues one extra conditional GET per hover/completion to the CDN host already serving `maven-metadata.xml` (~130–170ms cold, a 304 on repeat; document-open/diagnostics untouched), with `freshness.enabled: false` restoring the original zero-extra-request behavior. **Amended for Go (issue #2203):** with `freshness.enabled` (default `true`), a module fetched through the public proxy (`proxy.golang.org`, implicit or named in `GOPROXY`, or its test override; workspace-declared hops excluded) issues up to 16 extra `/@v/{version}.info` GETs, newest stable first, reading cached responses first (a cache hit does not count toward the 16) and stopping at the first version older than the cooldown window, and in any case at four fifths of the configured registry fetch timeout (`fetch_timeout`; 4 s at the 5 s default, 800 ms at the 1 s minimum) after the fetch started (the `/@v/list` time included), so a partial result is always returned before the fetch times out. Callers without a fetch deadline (hover, code actions, completion) keep an 800 ms budget. The walk also stops at the first failed or timed-out lookup (an answered `.info` with an unparseable `Time` cuts only that version and the walk continues). A version whose date lookup was cut counts as not verified: the cooldown holds it and bulk updates do not write it (FR-005 below). This runs on the registry fetch triggered at document open, unlike the Maven/Gradle exception, and can add up to four fifths of `fetch_timeout` per uncached module (fetches run up to 20 at a time). Any other hop (a private proxy whose normalized URL is not the canonical public proxy URL, or a workspace-declared one) issues no extra request, so its versions stay undated and the cooldown does not hold them. `freshness.enabled: false` restores zero extra requests. npm, NuGet, and Swift remain deferred under the original, unamended constraint. No observable hover/completion latency regression for the ecosystems this constraint still applies to unmodified (for Go, the non-public proxy routes)

### FR-005

- **Old:** WHEN a version's publish timestamp cannot be parsed or is absent from the registry response THE SYSTEM SHALL fall back to current pre-feature behavior for that version with no error surfaced to the user
- **New:** WHEN a version's publish timestamp cannot be parsed or is absent from the registry response THE SYSTEM SHALL fall back to current pre-feature behavior for that version with no error surfaced to the user. This applies to registries that never offer a date for the version. WHEN a publish-date lookup the system started was cut (a failed or timed-out request, an answered `.info` whose `Time` cannot be parsed, the 16-request cap or the four-fifths `fetch_timeout` budget) THE SYSTEM SHALL instead fail closed for the versions left unchecked: the missing time is typed (`MissingPublishTime::LookupCut`), the cooldown blocks as `CooldownBlocker::PublishTimeUnknown`, bulk writes and "Update to <version>" actions do not write the version, and the diagnostic says the publish time could not be checked

## REMOVED

None.

## Deviations

- A zero cooldown window holds nothing and issues no `.info` request.
- The budget is four fifths of `fetch_timeout` (800 ms without a fetch deadline) instead of the planned fixed 800 ms (user-approved).
- A cut lookup fails closed (user-approved).
- Follow-up: #2219.
