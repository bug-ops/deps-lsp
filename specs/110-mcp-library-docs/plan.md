---
aliases:
  - MCP library docs plan
tags:
  - sdd
  - plan
  - mcp
created: 2026-12-17
status: shipped
related:
  - "[[110-mcp-library-docs/spec|spec]]"
  - "[[constitution]]"
---

# Technical Plan: library documentation in `deps-mcp` (Phase 1)

> [!info] References
> **Spec**: [[110-mcp-library-docs/spec|spec]] · **Tasks**: [[110-mcp-library-docs/tasks|tasks]]

## 1. Architecture

| Layer | Responsibility |
|-------|----------------|
| `deps-core::library_docs` | Types, per-source parsers, sanitizer, sectioning and caps; reusable by other adapters |
| `deps-core::cache` | Dated reads: revalidating for mutable inputs, peek for immutable ones; conditional revalidation |
| `deps-engine::library_docs` | `DocsSources`: per-ecosystem fetch (anonymous, origin-pinned, bounded); `routing::RoutingOracle`: routing verdict from project and operator configuration |
| `deps-mcp` `tools/docs.rs`, `tools/private.rs` | Declaration lookup, version selection, privacy verdict (also for `resolve_latest`), answer shape |
| `deps-go`, `deps-maven`, `deps-nuget`, `deps-npm` | Go routing hook (`registry_lookup`), POM parser, nuspec parser and file URLs, shared packument slot |

Decisions: no third-party documentation service and no new dependency; no local package caches or archives in Phase 1; publisher URLs are never fetched.

## 2. Requests per call

| Arm | Lock or explicit version | No version known |
|-----|--------------------------|------------------|
| Cargo, Deno `jsr:` | 2 | 3 |
| PyPI, Bundler, Maven, Gradle | 1 | 2 |
| Go | 2 | 2 |
| npm, Deno `npm:`, Dart, Composer | 1 | 2 |
| NuGet | 3 | 3 (README omitted while the service index is cold) |
| Swift, GitHub Actions, pre-commit, GitLab CI, private | 0 | 0 |

Immutable bodies (the only zero-request reuse): crates.io static readme, NuGet nuspec and readme, JSR version metadata and README, Maven POM. Everything else is revalidated.

## 3. Contracts

| Item | Preconditions | Postconditions | Undefined behaviour |
|------|---------------|----------------|---------------------|
| tool `library_docs` | `ecosystem` or `path` | private or undeterminable routing: `private_source`, no public request; missing release: `version_not_found`; ambiguity: `version_ambiguous`; source failure or offline miss: `docs_unavailable`; never another version's text | none |
| `DocsSources::release(&PublicName, version, confirmation)` | the name carries a public routing verdict | Ok: docs of that release with source URL and time; a release without README is not an error; unread fields in `not_read`; `DocsError`: `VersionNotFound`, `TooLarge`, `Offline`, `Unavailable` | none |
| `DocsSources::listing(&PublicName)` | the same | `Some` for NuGet only (flat list and confirmation); `None`: use the registry listing | none |
| `RoutingOracle::route(ecosystem, name, scope)` | called off the async workers | `Public(PublicName)` only when nothing reroutes the name; rerouted or undeterminable: `Private` | the residuals of spec NFR-SEC-007 |
| `library_docs::render(docs, section)` | none | sanitized, defused, at most 16 KiB of publisher bytes; same input, same bytes; unknown section: error | none |
| `HttpCache::get_cached_trusted_origin_dated` / `peek_trusted_origin_dated` | trusted prefix | dated body; the peek makes no request | a mutable resource read through the peek |
| `HttpCache::get_cached_trusted_origin_validated` / `revalidate_trusted_origin` | trusted prefix | body with validators, then `NotModified` or `Modified` | none |
| Go `registry_lookup(name)` | name passed validation | `Registry` only when the public route is allowed; otherwise a permitted chain or a non-public source | proxies that mirror the public one under another host |
| `deps_maven` POM parser, `deps_nuget::nuspec::parse_nuspec` | bytes within the body limit | metadata or an error; XML bounds enforced | none |

## 4. Testing

Mockito acceptance tests in `crates/deps-mcp/tests/acceptance/library_docs.rs` (request counts, selection, privacy, offline, sanitizing), a property test that sanitized output is inert, unit tests per parser, and a live pass over all 15 ecosystems.

## See Also

- [[110-mcp-library-docs/spec|spec]]
- [[109-mcp-server/plan|109 plan]]
- [[MOC-specs]]
