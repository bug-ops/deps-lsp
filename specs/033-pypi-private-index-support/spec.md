---
aliases:
  - PyPI Private/Custom Index Support
  - pip --index-url / --extra-index-url Resolution
tags:
  - sdd
  - spec
  - research
  - enhancement
  - pypi
  - security
created: 2026-09-02
status: shipped
related:
  - "[[constitution]]"
  - "[[MOC-specs]]"
  - "[[023-cargo-custom-registries/spec|Cargo Custom/Private Registry & Source-Replacement Resolution]]"
  - "[[032-npm-npmrc-registry-support/spec|npm .npmrc Custom/Private Registry Support]]"
---

# Feature: PyPI Private/Custom Index Resolution (`--index-url` / `--extra-index-url` / Poetry `source` / uv `index`)

> [!info] Metadata
> **Author**: k05h31@gmail.com
> **Issue**: none yet — file after this spec is reviewed
> **Branch**: (assign at implementation time, e.g. `feat/<issue>-pypi-private-index-support`)
> **Priority**: P3
> **Type**: research/enhancement (competitive parity gap)
> **Revision**: r4 (2026-12-06) — amends FR-005(c) (S3 `AccessDenied` 403 on a declared
> extra index is a miss, not terminal; issue #2380, user-approved, see FR-005(c) and
> NFR-003) and records the chain-halt WARN cause wording (issue #2381). r3 (2026-09-02) — r2 corrected FR-005/FR-006/FR-007/FR-008/FR-013,
> NFR-003, SC-002/SC-004 and the Edge Cases table after a `rust-critic` design
> review of `plan.md` found the original FR-005 resolution order backwards
> (leaked private package names to `pypi.org`, inverted the dependency-confusion
> protection the spec claims — verified against pip's own docs, which the r1
> draft cited without checking) and the Poetry unlabeled-priority default
> backwards (verified against Poetry's own docs). r3 fixes 6 further defects a
> second critic pass found in r2's own fixes: the uv `default`/`explicit`
> mapping (verified against uv's own docs, also backwards in r2), an
> undocumented terminal-on-transport-error trade-off (FR-005(c)/NFR-003(3)), an
> undefined zero-hop chain case, and `AlternateRegistry.index`'s contract
> (now documented as an opaque routing key for chain sources, not always a
> literal URL). See `plan.md`'s Revision History for the full critic findings
> both revisions address.

## 1. Overview

### Problem Statement

`deps-pypi` has zero support for private/custom package index resolution —
confirmed live this session by reading the crate directly:

- `crates/deps-pypi/src/registry.rs:21,24` hardcodes
  `const PYPI_BASE: &str = "https://pypi.org/pypi";` and
  `const PYPI_SIMPLE_BASE: &str = "https://pypi.org/simple";` with no
  override mechanism of any kind — every lookup, regardless of any
  project configuration, goes to the public registry.
- `crates/deps-pypi/src/parser/requirements.rs:34-35` lists `--index-url`
  and `--extra-index-url` in `KNOWN_OPTIONS`, but purely so a
  `requirements.txt` line starting with either token is correctly
  classified as "a pip option line, not a dependency" during parsing
  (confirmed by reading the full option-line handling around lines 20-48).
  The URL value that follows the flag is never captured, stored, or used
  to resolve a single package.
- `crates/deps-pypi/src/parser/pyproject.rs` has no handling for Poetry's
  `[[tool.poetry.source]]` table (which declares additional/private
  package sources, e.g. `priority = "explicit"` for a company Artifactory
  feed) or uv's `[tool.uv.index]` / `[[tool.uv.sources]]` tables — grepped
  for `source`/`extra-index` this session; the only `source` occurrences
  in the file are an unrelated `PypiDependencySource` enum field (git/path
  provenance) and byte-span bookkeeping, confirmed by reading the matches.
- No `pip.conf`/`pip.ini` (pip's own config-file mechanism, analogous to
  npm's `.npmrc` or Cargo's `.cargo/config.toml`) or
  `PIP_INDEX_URL`/`PIP_EXTRA_INDEX_URL` environment-variable handling
  exists anywhere in the crate.

This is the same silent-wrong-data bug class already fixed twice in this
project: issue #248 (Cargo) and the equivalent regression class closed by
[[032-npm-npmrc-registry-support/spec|032]] (US-004) for npm. Any
workspace using a self-hosted PyPI mirror (devpi, Artifactory, Azure
Artifacts, Nexus, a plain PEP 503 Simple HTML index behind a corporate
VPN) gets hover/diagnostic/completion data for the *wrong* index with no
indication anything is off — the LSP happily reports "up to date" or
"outdated" against `pypi.org` for a package that does not exist there at
all, or exists there with an unrelated version history.

`deps-cargo` (issues/PRs #431/#440/#441/#447) and `deps-npm`
(issue #502, PR #510, merged 2026-09-02) already ship a proven reference
pattern for exactly this class of problem, and the shared infrastructure
in `deps-core` is generic enough that `deps-pypi` needs no `deps-core`
change to reuse it:

- `DependencySource::AlternateRegistry { index, mirrors_public_registry }`
  (`crates/deps-core/src/parser.rs:894`) — a source-agnostic "resolved to
  a concrete, fetchable index URL" variant. `deps-pypi` would construct
  it directly (with `mirrors_public_registry: false`, the same choice npm made
  — no analogous mirror-verification concept exists for a PyPI-protocol
  index).
- `DependencySource::CustomRegistry { url }`
  (`crates/deps-core/src/parser.rs:882`) — the existing "present, but not
  resolved to a concrete, fetchable index" fail-closed state.
  `is_version_resolvable()` is already `false` for it
  (`crates/deps-core/src/parser.rs:920`), so every existing fail-closed
  gate (hover, diagnostics, code actions) applies with zero new code.
- `Registry::get_versions_from` / `get_latest_matching_from`
  (`crates/deps-core/src/registry.rs`) — defaulted trait methods any
  `Registry` impl can override; `deps-pypi`'s registry client would
  override these exactly as `CargoRegistry` and `NpmRegistry` do.
- `EcosystemFormatter::can_resolve_source` (added by #440's FR-016,
  defaulted to `DependencySource::is_version_resolvable()`) — the single
  override point gating hover/diagnostics/code-actions; `PypiFormatter`
  would override it exactly as `CargoFormatter`/`NpmFormatter` do.
- `deps_core::net_policy` (`HostClass`, `classify_host`,
  `RegistryAccessPolicy`, `WorkspaceRegistryAccess`) — the SSRF-hardening
  host classifier already gating Cargo's and npm's workspace-declared
  registries behind the shared `registries.workspace_registries` setting
  (`off` / `public_only` / `all`, default `public_only`, renamed from
  `cargo.workspace_registries` by [[032-npm-npmrc-registry-support/spec|032]]'s
  FR-008 precisely so later ecosystems would not need a parallel key).
  `deps-pypi` reuses this same setting.

What `deps-pypi` needs on top of that shared foundation is PyPI-specific:
parsing `requirements.txt` `--index-url`/`--extra-index-url` flag values
(currently discarded), Poetry's `[[tool.poetry.source]]` table, uv's
index-related tables, and — the one piece with no clean Cargo or npm
analogue — **`--extra-index-url`'s additive, multi-index semantics**: pip
checks *all* configured indexes for a match (first successful match wins
by default), unlike Cargo's replace-with (strictly one index per
dependency) or npm's scope-exclusive routing (one registry per `@scope`
prefix). See FR-005 and the Open Questions below for how this spec
proposes to narrow that ambiguity for phase 1 rather than fully solve
pip's real resolution-order semantics.

**Demand evidence** (verified live via `gh issue view` against
`filllabs/dependi`, this project's closest tracked competitor, per
`.local/testing/playbooks/competitive-parity.md`'s "Private/alternative
registry support" row): of the private/alternate-registry issues tracked
there as open against Dependi, three are PyPI-specific — the single
largest concentration for any one ecosystem in that list:

- `` github.com/filllabs/dependi/issues/285 `` — "Python / support
  private pypi simple html endpoint" (user wants PEP 503 Simple HTML
  index support for a private PyPI mirror — not even PEP 691 JSON, the
  plain HTML form).
- `` github.com/filllabs/dependi/issues/292 `` — "Add support for extra
  index servers" (user on Azure Artifacts private feed, needs BOTH
  `pypi.org` AND a private feed simultaneously — i.e. genuine
  `--extra-index-url` additive semantics, not a replace-only override).
- `` github.com/filllabs/dependi/issues/293 `` — "Unable to resolve Azure
  package feed" (same root cause as #292, filed independently as a bug by
  a different user — corroborating signal, not a single voice).

This is a stronger demand-concentration signal than the npm case that
justified issue #502/PR #510 (which had no comparable issue-count
concentration on Dependi's tracker for a single ecosystem).

`gh issue list --search "pypi private index"` and
`--search "extra-index-url"` against this repository (`bug-ops/deps-lsp`)
both returned zero hits this session — this is not a duplicate of an
existing open or closed issue.

> [!warning] Assumptions
> - Target indexes speak either the PEP 503 Simple HTML format or the
>   PEP 691 Simple JSON format `deps-pypi` already parses for the public
>   index (`PYPI_SIMPLE_BASE`/`SIMPLE_API_ACCEPT`,
>   `crates/deps-pypi/src/registry.rs:24,32`) — devpi, Artifactory PyPI
>   remote/virtual repos, Nexus, and Azure Artifacts feeds all implement
>   PEP 503 Simple HTML; PEP 691 JSON support is inconsistent among
>   self-hosted indexes. A private-index resolver must content-negotiate
>   the same way the public-index client already does (`Accept:
>   application/vnd.pypi.simple.v1+json` with a graceful fallback path),
>   **not** assume JSON-only — this is the PyPI-specific nuance flagged in
>   the finding and is load-bearing for FR-004.
> - `requirements.txt`/`constraints.txt` `--index-url`/`--extra-index-url`
>   flag values, Poetry's `[[tool.poetry.source]]` table, and uv's
>   `[tool.uv.index]` table are the three in-scope configuration surfaces
>   for phase 1 (see FR-001 through FR-003). `pip.conf`/`pip.ini` and
>   `PIP_INDEX_URL`/`PIP_EXTRA_INDEX_URL` environment variables are a
>   fourth, real configuration surface pip itself supports but this spec
>   does **not** commit to implementing — see Open Questions.
> - **Divergent from both Cargo and npm's trust model, and unresolved by
>   this spec**: an index URL may legitimately embed HTTP basic-auth
>   userinfo (`https://user:pass@internal.example/simple`) per pip's own
>   documented convention, or rely on `keyring`/`.netrc` credential
>   resolution outside the URL entirely. Neither Cargo's nor npm's
>   phase-1 rule (reject any URL with embedded userinfo, parse no
>   auth-shaped key at all) has been re-validated against pip's specific
>   conventions here — see Out of Scope and Open Questions.

### Goal

A PyPI/pip dependency whose applicable index is overridden via
`requirements.txt` `--index-url`/`--extra-index-url`, Poetry's
`[[tool.poetry.source]]`, or uv's `[tool.uv.index]` gets the same
hover/diagnostic/completion value a `pypi.org` dependency gets today —
with zero regression for projects declaring no custom index, and with no
credential ever read, stored, or transmitted in this phase (auth wiring
deferred, see Out of Scope).

### Out of Scope

> [!danger] Explicit Exclusions
> - **All auth/credential handling** — HTTP basic-auth embedded in an
>   index URL (`https://user:pass@host/simple`), pip's `keyring` backend
>   integration, `.netrc` resolution, and any `PIP_INDEX_URL`-embedded
>   credential form. Phase 1 resolves *which* index a dependency belongs
>   to and fetches it unauthenticated; any URL with embedded userinfo
>   fails closed per FR-006/FR-011, matching the Cargo/npm precedent
>   exactly — it never reads, stores, or transmits a credential. `keyring`
>   and `.netrc` receive no detection or acknowledgment in phase 1. This
>   mirrors how [[032-npm-npmrc-registry-support/spec|032]] scoped npm's
>   `_authToken` family out of its own phase 1. A dedicated follow-up spec
>   is the right place to revisit pip's broader credential conventions.
> - **`pip.conf`/`pip.ini`** (pip's own INI-style config-file mechanism —
>   the closest PyPI analogue to `.npmrc`/`.cargo/config.toml`) and
>   **`PIP_INDEX_URL`/`PIP_EXTRA_INDEX_URL`-family environment
>   variables**. Both are real, commonly-used configuration surfaces (in
>   some CI/enterprise setups, the *primary* one — a `requirements.txt`
>   may declare no index flags at all and rely entirely on an ambient
>   `pip.conf`). Deliberately deferred to a separate follow-up spec: file
>   discovery precedence (per-project / per-user / per-site /
>   `PIP_CONFIG_FILE`) and env-var-vs-file precedence need to be
>   re-verified against current pip documentation before committing to an
>   implementation, which is out of this spec's scope. A workspace
>   relying solely on `pip.conf`/`PIP_*` env vars sees **no improvement**
>   from this spec's phase 1 — file the follow-up issue once this phase
>   ships.
> - **uv's `[tool.uv.sources]` non-index-routing variants** — uv's
>   `[tool.uv.sources]` table supports several key shapes; only the
>   `index = "<name>"` shape (routes a dependency to a named
>   `[tool.uv.index]` entry — registry routing, in scope per FR-013,
>   added 2026-09-02 after critic review found named uv indexes were
>   otherwise unreachable) is routed. A dependency with `git =`, `path =`,
>   `workspace = true`, or any other provenance-pinning shape is not looked
>   up in any index; reading the provenance itself (repository, revision,
>   path) stays a separate problem and remains excluded.
> - **Package-name search/completion** for an index that does not
>   implement a PEP 503/691-compatible listing endpoint — same choice
>   [[032-npm-npmrc-registry-support/spec|032]]'s FR-011 made for npm:
>   unconditional no-op for alternate-index-resolved dependencies rather
>   than a per-index capability probe.
> - **A dedicated config-file watcher** — same choice Cargo's FR-013 and
>   npm's FR-016 made: document staleness (edits take effect on next
>   reparse of the affected manifest/requirements file) rather than build
>   a new watcher subsystem.
> - **Full pip index-priority/resolution-order semantics** — real pip
>   resolution across multiple `--extra-index-url` entries involves
>   version-matching across *all* configured indexes with configurable
>   tie-breaking (and, notoriously, a well-documented security footgun
>   where a malicious public package can shadow a same-named private one
>   — "dependency confusion"). This spec's FR-005 defines a deliberately
>   narrower phase-1 behavior and does not attempt to replicate pip's
>   full resolver; the dependency-confusion angle itself is flagged as a
>   Success Criterion (SC-004) rather than solved algorithmically in
>   phase 1.

## 2. User Stories

### US-001: `--index-url` full-mirror resolution in `requirements.txt`

AS A developer whose company routes all pip traffic through a corporate
mirror (Artifactory/devpi/Nexus)
I WANT dependencies in `requirements.txt` to resolve against that mirror
SO THAT hover/diagnostics reflect what my mirror actually serves (which
may lag or diverge from the public index)

**Acceptance criteria:**
```
GIVEN a requirements.txt starting with
      --index-url https://pypi.mycorp.example/simple/
WHEN I hover over any dependency declared later in the file
THEN the hover reflects pypi.mycorp.example's data, not pypi.org's, and
     no request is sent to pypi.org for that dependency
```

### US-002: `--extra-index-url` additive private-package resolution

AS A developer on an Azure Artifacts private feed who also needs public
PyPI packages in the same project
I WANT a dependency published only on my private feed to resolve there
SO THAT hover/diagnostics work for it without breaking public-package
resolution for everything else in the same file

**Acceptance criteria:**
```
GIVEN a requirements.txt containing
      --extra-index-url https://pkgs.dev.azure.com/myorg/_packaging/myfeed/pypi/simple/
  AND a dependency name that exists only on that private feed
WHEN I hover over that dependency
THEN the hover shows data resolved from the extra index, not "package
     not found" against pypi.org alone
```

### US-003: Poetry `[[tool.poetry.source]]` resolution

AS A developer using Poetry with a declared private source
I WANT dependencies routed to that source (per Poetry's `priority`
semantics) to resolve against it
SO THAT hover/diagnostics reflect the correct index for a
`pyproject.toml`-based project, not only `requirements.txt`

**Acceptance criteria:**
```
GIVEN a pyproject.toml with
      [[tool.poetry.source]]
      name = "internal"
      url = "https://pypi.mycorp.example/simple/"
      priority = "explicit"
  AND a dependency declared with source = "internal"
WHEN I hover over that dependency
THEN the hover reflects pypi.mycorp.example's data
```

### US-004: No regression for public-only projects

AS A developer with no index override anywhere in my project
I WANT the LSP to keep behaving exactly as it does today
SO THAT this feature introduces zero risk for the overwhelming majority
of PyPI/pip projects

**Acceptance criteria:**
```
GIVEN no --index-url/--extra-index-url flag, no [[tool.poetry.source]],
      and no [tool.uv.index] table anywhere in the project
WHEN I hover over any dependency
THEN the hover is byte-identical to pre-feature behavior (pypi.org)
```

### US-005: Unresolved/misconfigured index fails closed

AS A developer whose `--index-url` or `[[tool.poetry.source]]` entry
points at an unreachable, invalid, or policy-blocked URL
I WANT the LSP to show no data for dependencies routed to it rather than
silently checking the public index
SO THAT I never mistake a stale/wrong public-index result for my private
index's actual state — and, symmetrically, so a malicious or
typo-squatted public package cannot silently supersede a private package
of the same name (the dependency-confusion risk noted in Out of Scope)

**Acceptance criteria:**
```
GIVEN --index-url not-a-valid-url in requirements.txt
WHEN I hover over any dependency in that file
THEN no version data is shown, and no request is sent to pypi.org for
     that dependency (mirrors the regression class issue #248 fixed for
     Cargo and the equivalent class 032 closed for npm)
```

## 3. Functional Requirements

Use EARS notation. Prefix with FR-NNN.

| ID | Requirement | Priority |
|----|------------|----------|
| FR-001 | THE SYSTEM SHALL parse `--index-url <url>` and `--extra-index-url <url>` option lines in `requirements.txt`/`constraints.txt` (both `--flag value` and `--flag=value` spellings, matching the existing `KNOWN_OPTIONS` token-recognition grammar in `crates/deps-pypi/src/parser/requirements.rs`) and capture the URL value, instead of discarding it as today | must |
| FR-002 | WHEN an `--index-url` value is present and passes URL validation (see FR-006) THE SYSTEM SHALL treat it as the replacement default index for every dependency in that file that has no more specific override — analogous to npm's top-level `registry=` (032 FR-003) and Cargo's `[source]` replace-with | must |
| FR-003 | WHEN one or more `--extra-index-url` values are present and pass URL validation THE SYSTEM SHALL treat each as an additional index to be checked for dependencies not found (or not yet resolved) via the primary index — see FR-005 for the phase-1 resolution-order rule that narrows pip's full multi-index semantics | must |
| FR-004 | THE SYSTEM SHALL content-negotiate against a resolved alternate index on the alternate tier — requesting `application/vnd.pypi.simple.v1+json, text/html;q=0.1` (PEP 691 preferred) and parsing the PEP 503 Simple HTML response when the alternate index does not honor the `Accept` header or returns `text/html` (the public tier stays JSON-only). The HTML fallback is valid if either (a) at least one anchor is a release file of the requested project (a filename that parses to a version of that package) or (b) the page carries `<meta name="pypi:repository-version">` (PEP 629), in which case an empty listing is valid and the chain continues like an empty JSON listing; comments and `<script>`/`<style>` bodies are ignored when looking for anchors and the meta tag. Any other HTML response (sign-in page, 203 landing page, page with no matching files and no repository-version meta tag) is a terminal parse failure that halts the chain with no fallthrough to the next index or `pypi.org` (FR-005(c)) — because self-hosted indexes (devpi, Artifactory, Azure Artifacts) do not reliably serve PEP 691 JSON, unlike `pypi.org` | must |
| FR-005 | Resolution order depends on whether `--index-url` is **explicit** in the file. **(a) Explicit primary**: WHEN a dependency name is present on both the explicit `--index-url` index and one or more `--extra-index-url` indexes THE SYSTEM SHALL resolve it against the explicit primary first, only falling through to `--extra-index-url` indexes (declaration order) if the package is absent there — an explicit `--index-url` is a deliberate, user-stated choice to check that index first, so this direction carries no name-disclosure risk. **(b) No explicit primary**: WHEN a file has one or more `--extra-index-url` values but no explicit `--index-url` THE SYSTEM SHALL check the declared extras (declaration order) **before** the implicit public `pypi.org` fallback — never the reverse. Rule (b) exists specifically so a private-only package name (US-002) is never sent to `pypi.org` before the user's own declared index has had a chance, and so a same-named public package can never silently shadow a private one the user explicitly configured. This is the sole phase-1 resolution-order rule — no configuration escape hatch; revisit only if a concrete workspace need for a different order surfaces after shipping. **Corrected 2026-09-02** (critic review, verified against pip's own docs — see NFR-003): pip itself documents no precedence between `--index-url`/`--extra-index-url` ("there is no priority in the locations that are searched... the best match... is selected") and explicitly warns `--extra-index-url` is unsafe for private packages precisely because of this merge-and-pick-best behavior. This spec deliberately does **not** replicate that unsafe pip default — rule (b) is a phase-1 safety choice, not a claim of pip-behavior parity. **(c) Transport failure on any hop other than the last is terminal, not skipped** (confirmed 2026-09-02, second critic pass): a connection error, timeout, or 5xx from a hop THE SYSTEM SHALL propagate immediately as the chain's result rather than falling through to the next hop — including case (b)'s declared extras. This means an unreachable declared extra (e.g. a developer off the corporate VPN) halts resolution for *every* dependency in that file, including ordinary public ones, rather than silently falling through to `pypi.org` — a deliberate, confirmed trade-off: falling through on transport failure would send every affected package's name to `pypi.org` whenever the private index is merely unreachable, which is the exact disclosure NFR-003(2) exists to prevent. `PackageNotFound` (an explicit 404, or a 200 response with an empty listing) continues to the next hop — see NFR-003(3) for the required distinguishable diagnostic this produces. **Amended r4 (2026-12-06, user-approved, resolves the "Ask First" gate on FR-005; issue #2380)**: an HTTP 403 whose response body is an S3 `<Error><Code>AccessDenied</Code>` document is **also** treated as `PackageNotFound` for any explicitly-declared index hop (an extra or an explicit primary; never the implicit `pypi.org` tier, where 403 is never a miss), because that is how an S3-backed index (e.g. `download.pytorch.org/whl/cpu`) says "no such project" for packages it does not host; without this, the common PyTorch `--extra-index-url` setup halted every dependency in the file. The first 1 KiB of the body is read and must contain `<Code>AccessDenied</Code>`; it is surfaced by `deps-core`'s cache layer as a typed S3-AccessDenied marker, which `deps-pypi` matches on (no string matching in `deps-pypi`). **Every other 403 stays terminal** (no body, any other body, the marker appearing only after the first 1 KiB, an unreadable body, a 403 carrying rate-limit evidence), as do 401, 5xx, timeouts, transport errors and a 200 body that is not an index page. **Accepted residual risk (user sign-off 2026-12-06)**: S3 returns the same `<Code>AccessDenied</Code>` document when a bucket policy (IP/VPC condition) denies an unauthenticated request, and the code cannot tell that apart from "no such project". A private S3-backed index queried outside its network (e.g. off-VPN) therefore falls through to the next hop and, with no explicit primary, to `pypi.org`, leaking the package name — the NFR-003(2) disclosure, for this one index class. Mitigation for users: do not declare such an index as an `--extra-index-url`; declare it as the explicit `--index-url` (primary), or front it with a proxy that answers 404 for unknown projects. Other 403s (credential/permission) keep the NFR-003 protection. The chain-halt `tracing::warn!` names the halt cause as one of: transport error, HTTP status error, or response is not a recognized index page (issue #2381). **Amended r6 (#2660, #2651)**: rule (b) is about a file without a primary index. WHEN a requirements file it includes with `-r`/`-c`, the uv workspace root or a Hatch configuration supplies an index in place of the default one (or `--no-index`), THE SYSTEM SHALL NOT resolve a dependency that only the implicit fallback would send to `pypi.org`; an index such a source adds beside the default leaves a declared chain unchanged and keeps a plain dependency unresolved | must — the narrowed rule itself, not a promise of full pip-resolver parity |
| FR-006 | WHEN an explicit `--index-url`/`[[tool.poetry.source]]` (`primary`/`default` priority)/`[tool.uv.index]` (`default = true`) URL value is present but fails validation (non-https, contains userinfo, or is not well-formed) or is blocked by FR-008's policy THE SYSTEM SHALL represent the affected dependency's source as `DependencySource::CustomRegistry { url: <the raw value as written> }` — the existing `deps-core` variant whose `is_version_resolvable()` is already `false` — logging a `tracing::warn!` naming the raw value, and SHALL NOT fetch that dependency's name against `pypi.org`. WHEN an `--extra-index-url`/supplemental-priority-source value fails the same validation THE SYSTEM SHALL log the same warning but SHALL drop only that entry from the fallback chain (per FR-005) rather than failing the whole dependency closed — an extra is additive/optional by definition, so one misconfigured extra must not block resolution via the primary or the remaining valid extras/implicit public fallback. Userinfo rejection follows the Cargo/npm precedent exactly — resolved, not deferred: pip's URL-embedded-credential and `keyring`/`.netrc` conventions are out of scope for phase 1 (see Out of Scope), so the fail-closed-per-entry rule applies uniformly regardless of pip-specific auth mechanisms | must |
| FR-007 | THE SYSTEM SHALL parse Poetry's `[[tool.poetry.source]]` table entries (`name`, `url`, and `priority` keys) in `pyproject.toml`, and SHALL resolve a dependency declaring `source = "<name>"` against the matching entry's `url`, subject to the same FR-006 validation and FR-008 policy gate. An entry with no explicit `priority` key SHALL be treated as `priority = "primary"` — this matches current Poetry documentation ("Sources without a priority are considered primary sources, too"), verified live 2026-09-02 (see plan.md for the citation; the original phase-1 draft of this spec had this backwards as `supplemental` and has been corrected). **When at least one `primary`/`default`-priority source is configured, no implicit `pypi.org` hop is appended** — also verified live against current Poetry documentation ("If you configure at least one primary source, the implicit PyPI source is disabled"), added 2026-09-02 after a second critic pass found the original citation incomplete: without this second sentence, FR-005(a)'s "no implicit public hop for an explicit primary" rule reads unmotivated for Poetry specifically and could be mis-"fixed" later into appending one, breaking Poetry parity | must |
| FR-008 | THE SYSTEM SHALL classify every **explicitly-declared** resolved index URL's host (an explicit `--index-url`, every `--extra-index-url`, every Poetry/uv source) through `deps_core::net_policy::classify_host` and gate the fetch behind the existing shared `registries.workspace_registries` setting (`off` / `public_only` / `all`, default `public_only`) — the same setting Cargo and npm already gate on, reused as-is with no new `pypi.*` key, consistent with why 032's FR-008 renamed it away from a Cargo-specific name in the first place. The **implicit public `pypi.org` fallback** used by FR-005(b) is never subject to this gate — it is the same ungated public-tier client `deps-pypi` already uses for every plain dependency today, so `workspace_registries = off` blocks only the explicitly-declared extras/primary, never ordinary public-package resolution in the same file (this is the fix for a defect the critic review found in the original phase-1 draft: routing every dependency in an extras-carrying file through the gated chain would have made `off` incorrectly break plain public packages too) | must |
| FR-009 | THE SYSTEM SHALL add `PypiFormatter::can_resolve_source` (overriding the existing defaulted `EcosystemFormatter::can_resolve_source` hook) so hover/diagnostics/code-actions correctly gate on a resolved `AlternateRegistry` source — no `deps-core` trait change required | must |
| FR-010 | THE SYSTEM SHALL add `Registry::get_versions_from` / `get_latest_matching_from` overrides on `deps-pypi`'s registry client, routing fetches for `AlternateRegistry`-sourced dependencies to the resolved index instead of `PYPI_BASE`/`PYPI_SIMPLE_BASE` — reuses the existing defaulted `deps-core::Registry` trait methods. WHEN a resolved `AlternateRegistry`'s `index` has no registered client THE SYSTEM SHALL return `PackageNotFound` and SHALL NOT fall back to `pypi.org` — the same fail-closed rule 032's FR-010 established for npm, closing the same #248 regression class | must |
| FR-011 | THE SYSTEM SHALL NOT read, log, or transmit any embedded URL userinfo (`user:pass@`) or any other credential-shaped value from an index URL — parsing SHALL reject (per FR-006) rather than strip-and-proceed, so no code path ever holds a credential value in memory. **Implementation requirement (added 2026-09-02, implementation-review round — the first implementation attempt violated this exact rule by logging and retaining the raw, full URL including userinfo)**: when FR-006's `tracing::warn!` names the rejected entry and when `CustomRegistry { url }` retains it for the document's lifetime, THE SYSTEM SHALL use a **redacted** form of the raw value (userinfo replaced with a fixed marker, e.g. `https://***@host/path`, not the literal `user:pass`) — never the unredacted raw string. This still lets a user identify *which* declared index was rejected without ever holding or displaying the credential itself. `keyring`/`.netrc` mechanisms receive no acknowledgment or detection in phase 1 — entirely out of scope, deferred to a dedicated auth-handling follow-up spec (see Out of Scope) | must — security-blocking |
| FR-012 | THE SYSTEM SHALL document `requirements.txt`/`pyproject.toml` index-declaration staleness as a known limitation (edits take effect on next reparse of the affected file) rather than add a dedicated file watcher, mirroring Cargo's FR-013 and npm's FR-016 resolution | must — the choice itself, not a specific mechanism, is mandatory |
| FR-013 | uv's `[tool.uv.index]` table entries (`name`, `url`, `default`, `explicit` keys) SHALL be parsed and resolved using the same FR-006/FR-008 validation and policy gate as Poetry sources and `requirements.txt` flags, mapped per uv's own documented semantics (verified live 2026-09-02 against `docs.astral.sh/uv/concepts/indexes/`, **corrected from an initial draft that had this backwards**): every entry that has neither `default = true` nor `explicit = true` is searched automatically for every dependency (a chain hop, in declaration order — the uv analogue of `--extra-index-url`, not a named-only source); the entry with `default = true` (uv permits at most one) is uv's lowest-priority, last-resort index — checked *after* every non-`explicit` entry, replacing the implicit `pypi.org` fallback in that final slot rather than acting as a checked-first primary; an entry with `explicit = true` is parsed into named sources only, never auto-included in the chain. In addition (added 2026-09-02, critic review — an `explicit` uv index was otherwise undeliverable), a `[tool.uv.sources]` entry of the form `<name> = { index = "<index-name>" }` SHALL be parsed and SHALL resolve that dependency against the matching `[tool.uv.index]` entry's URL (works for both `explicit` and non-`explicit` entries), the direct uv analogue of Poetry's FR-007 `source = "<name>"`. A list-form entry whose elements all name the same declared index SHALL bind that index. A dependency with any other `[tool.uv.sources]` shape (`git =`, `url =`, `path =`, `workspace = true`, several indexes, or a mix) SHALL NOT be looked up in any index, public or declared; reading such a source's provenance itself remains out of scope | should |
| FR-014 | Package-name search/completion for a dependency resolved to an alternate index SHALL no-op rather than error or query `pypi.org`, mirroring 032's FR-011 for npm | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-001 | Security | No credential-shaped value (URL userinfo, or any future `keyring`/`.netrc`-adjacent field) is ever parsed, held in memory, logged, or transmitted in phase 1 — verified by a structural test asserting the parsed config type has no field capable of holding such a value, matching the pattern Cargo's NFR-001 and npm's NFR-001 established |
| NFR-002 | Security | Every resolved index URL is validated (https-only, no userinfo, with the same test-only loopback carve-out precedent as Cargo/npm) and normalized (trailing slash handling consistent with PEP 503's `/simple/{name}/` path convention) before any network request |
| NFR-003 | Security | Three residual risks/costs, all must be stated for security-reviewer sign-off before implementation merges. **(1) Inbound reachability**: an unauthenticated HTTPS GET to a workspace-declared index still occurs, which is reachability into the user's internal network usable for existence probing by a hostile repository — mitigated identically to Cargo/npm by `registries.workspace_registries` defaulting to `public_only`. **(2) Outbound name disclosure** (added 2026-09-02, critic review — absent from the original phase-1 draft): resolving a dependency in a file with only `--extra-index-url` declared (no explicit primary) inherently requires querying *some* index for that package name; FR-005(b) mandates the declared extras are queried before the implicit `pypi.org` fallback specifically so a private package's name is never sent to the public index first, and so a same-named public package can never silently win over an explicitly-configured private one — this is the corrected, safer direction (the original draft had this backwards; verified against pip's own documentation, which explicitly warns `--extra-index-url` is unsafe for private packages for exactly this reason). Sign-off should confirm rule (b)'s ordering, not just its existence. **(3) Availability cost of (2)'s mitigation** (added 2026-09-02, second critic pass): FR-005(c)'s terminal-on-transport-failure rule, which (2) requires, means an unreachable declared extra blocks resolution for every dependency in that file — including ordinary public ones that have nothing to do with the private index — rather than degrading gracefully to `pypi.org`. THE SYSTEM SHALL surface a distinguishable diagnostic for this case **visible to the user through the LSP's normal hover/diagnostic surface** — not merely a `tracing::warn!` log line, which a user running without `RUST_LOG=debug` never sees (fixed 2026-09-02, implementation-review round: the first implementation attempt logged this correctly but never routed it to hover/diagnostics, so every affected dependency showed the same generic "registry lookup failed" message as any other network error, defeating the purpose of distinguishing this case at all). Wording along the lines of "extra index unreachable — resolution halted rather than falling back to pypi.org" so a developer working off-VPN can tell this apart from a genuinely broken/nonexistent package. Sign-off should confirm this availability/confidentiality trade-off is accepted, not merely that it exists. **Amended r4 (2026-12-06)**: FR-005(c)'s S3 `AccessDenied` 403 exception (a miss, not a halt) narrows the halt set: only a 403 whose body is the S3 `AccessDenied` error document continues to the next hop; every other 403 remains a halt with this diagnostic. **Residual risk, accepted by the user 2026-12-06**: a private S3-backed index answering `AccessDenied` to an unauthenticated request (bucket policy IP/VPC condition, off-VPN client) is indistinguishable from "no such project", so its package names can leak to `pypi.org` under FR-005(b); avoid by not declaring such an index as an extra (use it as the explicit primary) |
| NFR-004 | Performance | No additional filesystem/network activity for a project declaring no index override anywhere (`requirements.txt`, `pyproject.toml` Poetry/uv tables) — zero regression path, verified by existing test suite. **Amended r6**: the files that can declare an index without an operator setting (included requirements files, the uv workspace root, `hatch.toml`) are read for every project. The workspace root and `hatch.toml` reads are cached; included requirements files are read on each parse, at most 256 files and 4 MiB |
| NFR-005 | Reliability | Zero behavior change for any project declaring no custom index — verified by the existing `deps-pypi` test suite producing unchanged results |
| NFR-006 | Maintainability | Both FR-005 orderings are verified by tests: (a) a package present on both an explicit primary and an extra resolves to the primary's data; (b) with no explicit primary, a package present on both a declared extra and `pypi.org` resolves to the extra's data and issues no `pypi.org` request for that name; (c) a package present only on an extra index resolves there without a "not found" false negative in either case |

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| `DependencySource::AlternateRegistry` | Existing `deps-core` variant, reused as-is — the FR-002/FR-003/FR-007 resolved state | `index: String`, `mirrors_public_registry: bool` (always `false` for PyPI, matching npm's choice). **Note (added 2026-09-02, second critic pass)**: `deps-core`'s doc comment describes `index` as "the resolved index URL" — accurate for Cargo/npm, which always store a literal URL there. PyPI's multi-hop chain sources (FR-005) instead store an **opaque, parser-owned routing key** (not a URL — see plan.md §3's `ResolvedChain::key`) for any dependency whose source is a chain rather than a single index; a single-hop named-source dependency (Poetry/uv `source`/`index =`) still stores that source's literal URL, matching Cargo/npm's convention. No `deps-core` consumer renders or parses this field as a URL today, so this is a documentation-level widening of the field's existing contract, not a type change — permitted by this spec's "Never widen the `deps-core` trait surface" boundary, which does not cover doc comments |
| `DependencySource::CustomRegistry` | Existing `deps-core` variant, reused as PyPI's FR-006 fail-closed state — no new variant introduced | `url: String` — the raw value as written; `is_version_resolvable()` already `false` |
| `PypiIndexConfig` | New `deps-pypi` type — resolved index configuration for one manifest/requirements file | `primary: Option<Result<PypiIndexUrl, InvalidEntry>>` (from `--index-url` or a `priority = "primary"`/`"default"`-equivalent Poetry source), `extras: Vec<Result<PypiIndexUrl, InvalidEntry>>` (declaration order preserved, FR-005), `named_sources: HashMap<String, Result<PypiIndexUrl, InvalidEntry>>` (Poetry `[[tool.poetry.source]]` keyed by `name`, consulted when a dependency declares `source = "<name>"`) |
| `InvalidEntry` | New `deps-pypi` type — a present-but-unusable entry, carrying what FR-006 needs to build `CustomRegistry` and to warn | `raw: String` (as written), `reason` (validation failure kind) |
| `PypiIndexUrl` | Validated, normalized index URL newtype, new and `deps-pypi`-local (mirrors `NpmRegistryIndex` from 032 rather than promoting a shared type — see Open Questions on whether a third near-identical newtype across Cargo/npm/PyPI is worth consolidating into `deps-core`) | https-only, no userinfo, PEP 503-path-normalized |
| `PypiRegistry` | Existing `deps-pypi` `Registry` impl, extended into a router mirroring `NpmRegistry`'s `alternates` map | `+ alternates: Arc<DashMap<String, Arc<PypiRegistry>>>` (root-owned only, keyed by chain identity — see plan.md's C2 fix, not by primary URL alone), `+ fallback_chain: Vec<Arc<PypiRegistry>>` (resolved clients, not raw URLs — see plan.md's C1 fix), `+ simple_base: String` (distinct from the existing `index_url` field, which is the package-*search* index only — see plan.md's C4 fix; version-fetch URLs are built from `simple_base`) |
| `Registry::get_versions_from` / `get_latest_matching_from` | Existing defaulted `deps-core::Registry` trait methods | Overridden by `PypiRegistry`, no signature change |
| `EcosystemFormatter::can_resolve_source` | Existing defaulted `deps-core` trait method | Overridden by `PypiFormatter`, no signature change |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| No `--index-url`/`--extra-index-url`/Poetry source/uv index anywhere | Byte-identical to today's behavior (US-004) |
| `--index-url` present (explicit primary), no dependencies reference anything special | Every dependency in the file routes to the new primary index first, then declared extras (FR-002, FR-005a) |
| Only `--extra-index-url` present, no `--index-url` | Every dependency routes through the declared extras first, implicit public `pypi.org` last (FR-005b) — **not** the reverse |
| Explicit `--index-url` present, dependency exists on both primary and extra | Primary index's data wins (FR-005a, NFR-006) |
| Only `--extra-index-url` present, dependency exists on both an extra and `pypi.org` | The extra's data wins — `pypi.org` is never queried for that name until every declared extra misses (FR-005b, NFR-003) |
| `--extra-index-url` present, dependency exists only on the extra index | Resolved via the extra index, not reported "not found" (US-002, FR-005) |
| Explicit `--index-url not-a-valid-url` | Source becomes `CustomRegistry { url: "not-a-valid-url" }`; warn logged; no `pypi.org` fallback (FR-006, US-005) |
| An `--extra-index-url` entry fails validation, primary or other extras are still valid | That one entry is dropped from the chain (warn logged); resolution proceeds via the primary/remaining valid extras/implicit public fallback — does **not** fail the whole dependency closed (FR-006, corrected 2026-09-02) |
| Index URL contains embedded userinfo (`https://user:pass@host/simple/`) | Rejected per FR-006/FR-011 → fails closed per the entry-specific rule above (Cargo/npm precedent, resolved for phase 1) |
| `[[tool.poetry.source]]` entry with no `priority` key | Treated as `priority = "primary"` (FR-007, corrected 2026-09-02 — matches current Poetry docs) |
| `[[tool.poetry.source]]` entry with no matching `source = "<name>"` on any dependency | Parsed but never consulted — no effect |
| `pyproject.toml` dependency declares `source = "<name>"` with no matching `[[tool.poetry.source]]` entry | Treated as unresolvable per FR-006 (name looked up, not found in `named_sources`) rather than silently falling back to `pypi.org` |
| Alternate index returns PEP 503 HTML instead of PEP 691 JSON | Parsed via the HTML-fallback path (FR-004) when it lists release files of the package or carries the PEP 629 repository-version meta tag (empty listing, chain continues) — not treated as an error; other HTML halts the chain (FR-004, FR-005(c)) |
| Alternate index unreachable / times out | No version data shown; no panic; identical shape to public-index-unreachable handling today; a timeout/5xx does **not** trigger fallthrough to the next chain entry the way `PackageNotFound` does (see plan.md's failure-taxonomy fix) |
| `requirements.txt` `--index-url`/`--extra-index-url` edited after initial resolution | Stale until the affected file is next reparsed (FR-012, documented limitation) |
| `workspace_registries = off`, file has an **explicit valid `--index-url`** plus a blocked `--extra-index-url` | The extra drops out of the chain (FR-006); the chain still has a working hop (the explicit primary), so every dependency resolves via it exactly as under `public_only`/`all` (FR-008) — corrected 2026-09-02 (this is the S6 fix: a blocked extra never breaks a chain that still has a valid hop) |
| `workspace_registries = off`, file declares **only** `--extra-index-url` entries (no explicit primary), every extra blocked | Every extra drops out (FR-006); with no explicit primary, the resulting chain has zero hops. THE SYSTEM SHALL resolve every plain dependency in that file as plain `DependencySource::Registry` (byte-identical to a file with no declarations at all) — **not** per-dependency fail-closed and **not** an undefined/empty `AlternateRegistry` chain (fixed 2026-09-02, second critic pass — this case was previously undefined; there is no per-package distinction at parse time, so every plain dependency in an extras-only file necessarily shares this outcome) |
| A declared index hop (`--extra-index-url` or explicit primary) answers HTTP 403 with an S3 `<Error><Code>AccessDenied</Code>` body for a package it does not host (e.g. `download.pytorch.org/whl/cpu`) | Treated as `PackageNotFound`: the chain continues to the next hop (FR-005(c), amended r4, issue #2380). A 403 with no body, another body, or the marker only after the first 1 KiB halts the chain as before. Residual risk: a private S3 index denying by bucket policy looks identical and leaks the name to `pypi.org` (accepted, NFR-003) |
| A declared `--extra-index-url` is unreachable (connection error/timeout) with no explicit primary in the file (FR-005(b)/(c)) | Resolution halts for every dependency in that file, including ordinary public ones — a distinguishable diagnostic is shown (NFR-003(3)), not a silent/generic failure. Confirmed 2026-09-02 as an intentional availability/confidentiality trade-off, not a defect |
| Chain resolution reaching the "supplemental"/extras stop condition | Stops at the first hop with *any* non-empty version list — an approximation of Poetry's own "yields a compatible package **distribution**" (version-aware) condition, not a full re-implementation of it. Stated explicitly (added 2026-09-02, second critic pass) as a phase-1 divergence, consistent with this spec's existing disclaimer that it does not replicate pip's/Poetry's full resolver |
| An index URL resolves to an RFC1918/loopback host under the default `public_only` policy | Blocked by FR-008's policy → that entry drops from the chain (extras) or fails closed (explicit primary); permitted only under `all` |
| Same package name present with different indexes on two separate requirement lines (rare but possible via multiple `-r` includes) | Out of scope for phase 1's per-file resolution model — documented limitation, not silently merged |
| `-r base.txt` include declares `--index-url`, the includer file's own dependencies do not | Config does not propagate along the include graph in phase 1 — the includer's dependencies resolve against `pypi.org` unless it declares its own override. Documented known limitation (decided 2026-09-02), not implemented in phase 1 |
| `pip.conf`/`PIP_INDEX_URL` present, no in-file `--index-url` | A sole usable index is queried by `deps-lsp` and `deps-cli` (amendment r5, FR-015 to FR-024); any other routing setting leaves the dependencies unresolved ([[109-mcp-server/spec#FR-020\|109 FR-020]]) |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Private-index dependency (via `--index-url`) shows live hover/diagnostic/completion data | Pass on a real or mocked devpi/Artifactory-shaped PEP 503 fixture |
| SC-002 | `--extra-index-url`-only dependency (absent from the public/primary index) resolves correctly | Pass on a fixture mirroring US-002/Dependi issue #292's Azure Artifacts scenario. **Caveat (added 2026-09-02)**: this verifies phase 1's unauthenticated resolution logic against a fixture that returns 200; the real Dependi #292/#293 Azure Artifacts feed requires authentication (401/403 unauthenticated) and is therefore only reachable once the deferred auth follow-up spec ships — SC-002 proves the routing/fallback mechanism works, not that the live Azure scenario is solved end-to-end in phase 1 |
| SC-003 | Zero regression on projects declaring no index override | Every existing `deps-pypi` test produces unchanged results |
| SC-004 | Misconfigured/unreachable extra never silently falls back to `pypi.org` ahead of a valid remaining index, and — the corrected direction (2026-09-02) — a private/extra-index match is never silently shadowed by a same-named `pypi.org` result when no explicit primary is declared | Test mirroring the #248/032 regression pattern, adapted for PyPI's FR-005(a)/(b) order: (a) explicit-primary-then-extras for files with `--index-url`; (b) extras-then-implicit-public for files without it. Asserts no `pypi.org` request occurs before the declared extras are exhausted in case (b), and that a `CustomRegistry`-sourced dependency never triggers a `pypi.org` request at all |
| SC-005 | No credential-shaped value is ever parsed into memory | Structural test per NFR-001/FR-011 |

## 8. Agent Boundaries

### Always (without asking)
- Run `cargo +nightly fmt --check`, `cargo clippy --all-targets --all-features --workspace -- -D warnings`, `cargo nextest run --workspace --all-features` before considering a task complete.
- Follow the Registry Integration Gate (`.claude/rules/continuous-improvement.md`) — verify against a real or mocked private PyPI-protocol index before filing the implementation PR.
- Update `CHANGELOG.md`, `ECOSYSTEM_GUIDE.md`, `.local/testing/coverage.md` (PyPI row), `.local/testing/playbooks/pypi.md` (create if absent), `.local/testing/regressions.md`.
- Reuse `DependencySource::AlternateRegistry`/`CustomRegistry`, `Registry::get_versions_from`/`get_latest_matching_from`, `EcosystemFormatter::can_resolve_source`, and `deps_core::net_policy` as-is rather than adding parallel `deps-pypi`-only mechanisms.

### Ask First
- Any decision that touches auth/credential handling (URL userinfo, `keyring`, `.netrc`) — explicitly out of scope for this spec; a dedicated follow-up spec owns pip's broader credential conventions.
- Implementing `pip.conf`/`PIP_INDEX_URL`/`PIP_EXTRA_INDEX_URL` support — explicitly out of scope, deferred to a separate follow-up spec; do not add ad hoc env-var reading in this feature.
- Consolidating `PypiIndexUrl` with Cargo's `RegistryIndex`/npm's `NpmRegistryIndex` into a shared `deps-core` type — a cross-crate refactor beyond this spec's own file scope, deferred until a third near-identical implementation makes the duplication concrete, not decided here.
- Any change to FR-005's phase-1 resolution-order rule (primary-then-extras) — this is a deliberate narrowing of pip's real resolver behavior, decided as the sole phase-1 rule with no configuration escape hatch; any deviation needs explicit sign-off given the dependency-confusion security angle (NFR-003). (Sign-off granted 2026-12-06 for exactly one deviation: the S3 `AccessDenied` 403 exception in FR-005(c), issue #2380; any further widening still needs sign-off.)

### Never
- Parse, log, or transmit any credential-shaped value (URL userinfo or otherwise) in this phase (FR-011).
- Fall back to `pypi.org` when an explicit `--index-url`/`--extra-index-url`/Poetry-source/uv-index override is present but fails to resolve (FR-006) — the exact bug class issue #248 fixed for Cargo and 032 fixed for npm.
- Widen the `deps-core` `Registry`/`EcosystemFormatter` **trait** surface — every hook this spec needs already exists generically from the Cargo/npm work.

## 9. Open Questions

All blocking `[NEEDS CLARIFICATION]` items are resolved as of 2026-09-02:

- **Auth/credential handling**: resolved — reject any index URL with embedded
  userinfo, matching the Cargo/npm precedent exactly (FR-006/FR-011). No
  `.netrc` detection or acknowledgment in phase 1; pip's broader credential
  conventions (`keyring`, `.netrc`, URL-embedded basic-auth) are entirely out
  of scope, owned by a dedicated future auth-handling spec.
- **`pip.conf`/`pip.ini` and `PIP_INDEX_URL`/`PIP_EXTRA_INDEX_URL`**:
  resolved — out of scope for this spec, deferred to a separate follow-up
  spec/issue filed after this phase ships. File-discovery precedence needs
  its own research pass rather than blocking this feature.
- **uv schema scope**: resolved — FR-013 covers `[tool.uv.index]` table
  entries (`name`, `url`, `default`) plus `[tool.uv.sources]`'s
  `index = "<name>"` shape (added 2026-09-02, critic review: a named uv
  index was otherwise unreachable). A dependency with any other
  `[tool.uv.sources]` shape (`git =`, `path =`, `workspace = true`) is not
  looked up in any index; reading that provenance is a distinct problem from
  this spec's scope.
- **FR-005 resolution order**: resolved, and **corrected 2026-09-02** after
  critic review found the original rule backwards. Two sub-rules: (a) an
  explicit `--index-url` is checked before its file's extras (safe — a
  deliberate user choice); (b) with no explicit primary, declared extras are
  checked *before* the implicit `pypi.org` fallback (not after) — verified
  against pip's own documentation, which states there is no precedence
  between `--index-url`/`--extra-index-url` and explicitly warns
  `--extra-index-url` is unsafe for private packages for exactly the reason
  rule (b) avoids. No configuration escape hatch in either sub-rule.

Non-blocking, deliberately deferred:

- Whether `PypiIndexUrl` should eventually be consolidated with Cargo's
  `RegistryIndex`/npm's `NpmRegistryIndex` into one `deps-core`-shared
  newtype is left for a later refactor once three near-identical
  implementations exist and the actual duplication is visible, rather than
  speculatively generalizing now (matches this project's stated MVP/
  no-premature-abstraction principle).

## Amendment r5: operator index (#2631)

`deps-lsp` and `deps-cli` query the one index an operator configured in place of `pypi.org`. This supersedes, for these settings only, the phase-1 exclusion of `pip.conf` and `PIP_INDEX_URL` in Out of Scope, Edge Cases, Agent Boundaries and Open Questions. Approved by the user. See [[109-mcp-server/spec#FR-020|109 FR-020]] and [[084-unified-registry-trust-rule/spec#2. Requirements (EARS)|084 FR-008]].

| ID | Requirement | Priority |
|----|------------|----------|
| FR-015 | Supported settings are those that replace the default index with one URL: `PIP_INDEX_URL`, `UV_INDEX_URL`, `UV_DEFAULT_INDEX` (including `name=url`) and `[global] index-url` in a user-level pip config located through `OperatorPath`. Extended by r6 (FR-025) | must |
| FR-016 | THE SYSTEM SHALL use an operator index only when every other routing setting is silent and all supported settings that are set agree on one URL; a conflict, an unreadable file or an unknown keeps the packages unresolved. A setting that holds the public URL is silent | must |
| FR-017 | The URL SHALL be https without userinfo, query, fragment or `$`, classified as Trusted ([[084-unified-registry-trust-rule/spec\|084]]); loopback, link-local and metadata hosts are always refused | must, security |
| FR-018 | THE SYSTEM SHALL request the index anonymously (no credential, netrc or keyring), over the Baseline egress tier and confined to the index's origin; search and metadata are disabled for this tier | must, security |
| FR-019 | IF the index answers 401, 403, 404, a server error, times out, redirects off its origin or has no registered client THEN THE SYSTEM SHALL return no data and never ask `pypi.org`. One notice per setting and cause names the setting: index returned no data, or index refused anonymous access (401/403, stating that credentials are not used); a rerouting setting keeps its earlier notice. Affected packages count for `--fail-on unchecked`. Offline records nothing | must |
| FR-020 | Only plain registry dependencies move to the operator index. A manifest chain that reaches the public index stays unresolved with the notice; private-only and named sources are unchanged. A dependency also stays unresolved when the manifest declares anything about its origin: an index, `--no-index` or `--find-links`, any `[tool.uv.sources]` entry for it, sources in `[tool.uv.pip]`, or a requirements option not known to name no source. `-r`/`-c` lines are not declarations. Exception (r6, FR-027): under `PIPENV_PYPI_MIRROR`, a `Pipfile` that declares nothing or only public sources moves | must, security |
| FR-021 | OSV and deps.dev SHALL NOT be asked about a moved dependency; its coverage gap is reported as an unverified mirror | must, security |
| FR-022 | Index queries are opt-in per adapter: `deps-cli` and `deps-lsp` opt in; `deps-mcp` does not, so its routing, notices and requests are unchanged (#2632 makes the routes an explicit input of each adapter). Exception: `deps-mcp` `resolve_latest` asks a sole operator index that every tool reads, for a name it keeps off public registries ([[109-mcp-server/spec#FR-021|109 FR-021]]; #2575) | must |
| FR-023 | `update --lockfile regenerate` SHALL start no Python lock tool when at least one pin names a dependency that FR-020 moved to the operator index, whichever setting named it; the outcome is unsupported, reason `operator-index`. Without such a pin, regeneration is unaffected by operator index settings. r6 adds no such rule for the Dart, Composer and Bundler tools (FR-031) | must, security |
| FR-024 | A token carried in the index URL path SHALL appear in no log, diagnostic, notice, JSON output or `Debug` | must, security |

These stay unresolved with the rerouting notice (#2641, narrowed by r6): `PIP_PYPI_URL`, `PIP_EXTRA_INDEX_URL`, `UV_INDEX`, `UV_EXTRA_INDEX_URL`, `*_NO_INDEX`, `*_FIND_LINKS`, rerouting requirement or constraint variables, `.venv/pip.conf`, `XDG_CONFIG_DIRS` files other than `/etc/xdg`, project-level `uv.toml` and `pdm.toml`, `PDM_CONFIG_FILE`, `ProgramData`, and other keys of those files.

> [!warning] Accepted limits
> - With an operator index, index options in files included by `-r`/`-c`, the uv workspace root's index settings and Hatch `env-vars` index variables count as declarations; nothing is routed to the index they name. Included files are read with pip's quoting rules, up to 4 MiB in all; a set over that, or an include naming a network share, counts as unread. A uv index key of an unexpected type counts as a declaration, and a workspace glob using `[` or `{` may name the member.
> - A lookup abandoned on a path without a fetch deadline records no notice.

## Amendment r6: what a declaration says, more operator settings, other ecosystems (#2660, #2651, #2641, #2640)

Approved by the user. No credential is read or sent.

| ID | Requirement | Priority |
|----|------------|----------|
| FR-025 | The operator index of FR-016 MAY also be named by `PIP_CONFIG_FILE`; `/etc/pip.conf`, `/etc/xdg/pip/pip.conf` and `/Library/Application Support/pip/pip.conf`; a user-level or `/etc` `uv.toml` and `UV_CONFIG_FILE` (`index-url`, or one `[[index]]` with `default = true` and only `name`/`url` beside it); `PDM_PYPI_URL` and the user PDM `pypi.url`; `PIPENV_PYPI_MIRROR`. Tool precedence holds: a machine-level default index is silent when `PIP_INDEX_URL` (pip) or `UV_DEFAULT_INDEX`/`UV_INDEX_URL` (uv), or the user's file of that tool, names the public index; a user-level one is silent when the variable does. Extra indexes and command sections still count. As uv does, no user-level or system `uv.toml` is read when `UV_CONFIG_FILE` names an existing file or `UV_NO_CONFIG` is true | must |
| FR-026 | A file located through a variable SHALL name an index only when the variable holds an absolute path outside the project and its repository; with no project directory to judge by, it names none. A configuration under `XDG_CONFIG_HOME` or `APPDATA` inside the project names none, and neither does a machine-wide one whose path is not absolute | must, security |
| FR-027 | A setting moves only the manifests its tool reads: pip settings and the uv variables as before; `uv.toml` moves `pyproject.toml` and requirements files; PDM moves `pyproject.toml`; Pipenv moves a `Pipfile` that declares nothing or only public sources | must |
| FR-028 | A declaration is judged by what it says: the public index, an index or find-links beside the default, or a replacement (another index in its place, or no index); the strongest wins. Included requirements files, the uv workspace root and `hatch.toml` (beside and above a `pyproject.toml`, together with `[tool.hatch]`) keep a plain dependency off `pypi.org` when they add or replace, with or without an operator setting. What cannot be read or parsed (a URL or `${VAR}` include, an unreadable included file, ancestor `pyproject.toml` or `hatch.toml`) declares nothing: without a setting the lookup is unchanged and a notice names it; with one, the package stays unresolved (approved by the user). Under a sole operator index, a package held back only by unread sources gets one notice per source, naming it and the setting, instead of the generic one (#2678). `deps-mcp` `check_manifest` reports the unread sources of the no-setting case as `index_source_unread` ([[109-mcp-server/spec#FR-019|109 FR-019]]; #2662) | must, security |
| FR-029 | Dart, Composer, Bundler and Maven SHALL query the operator index under FR-016 to FR-019, FR-021 and FR-022: `PUB_HOSTED_URL`; a global Composer `config.json`, read from the one home directory Composer itself takes (`COMPOSER_HOME`, else the first existing default, the XDG one only where an `XDG_*` variable or `/etc/xdg` exists), that redefines `packagist.org` as one `composer` repository, or turns it off and adds exactly one; a Bundler mirror for `https://rubygems.org` or `all` without a `FALLBACK_TIMEOUT`, from `BUNDLE_MIRROR__*` or the user's Bundler configuration; one unblocked Maven mirror of `*`, `external:*` or `central` in the user's or machine's `settings.xml` with no other repository there, or `MAVEN_REPO_CENTRAL`. Composer accepts a `metadata-url` only on the repository's own origin. A Maven mirror of `central` and `MAVEN_REPO_CENTRAL` stand in for Maven Central only, so Google-group coordinates stay unresolved; a `MAVEN_REPO_CENTRAL` that cannot be read leaves no mirror. A Bundler mirror with no compact-index entry for a gem reports it as not checked, never as unknown | must, security |
| FR-030 | WHEN an operator setting keeps a name of a Dart, Composer, Bundler, Maven or Gradle manifest off the public registry THE SYSTEM SHALL ask no public search for it and offer no package-name completion for it. The mechanism is the `SearchGate` of PR #2679, which also searches nothing when no state of the manifest can be read | must, security |
| FR-031 | `update --lockfile regenerate` keeps refusing only for Python (FR-023): `dart`, `composer` and `bundle` read the very setting that moved the package, and receive the environment, so they run | must |
| FR-032 | WHEN default-mode `update` applies a version that an operator mirror or a manifest-declared alternate registry reports without a publish date while a cooldown window is set THE SYSTEM SHALL apply it and state in the item's reason that the release cooldown was not checked; `--security-only` is unchanged (approved by the user) | must |

Project-level files (`.bundle/config`, `.mvn`, a virtualenv `pip.conf`), Gradle init scripts, pip and uv extra indexes and authenticated indexes stay unresolved.

## Amendment r7: Gradle mirror variable (#2669)

Gradle has no variable for a mirror, and init scripts are code this project does not interpret, so the operator names the mirror for this tool alone. No credential is read or sent by this amendment.

| ID | Requirement | Priority |
|----|------------|----------|
| FR-033 | `deps-lsp` and `deps-cli` SHALL read `DEPS_LSP_GRADLE_MIRROR`. A value that passes FR-017 names the mirror of every Gradle dependency of a default repository, Google and Plugin Portal coordinates included: versions come from the mirror, and no public repository, licence, advisory or deps.dev request names such a dependency. It stands for whatever init scripts and JVM options say (superseding r6's exclusion of init scripts for these dependencies). A set value that does not pass keeps them unresolved with a notice naming the variable. Repositories a build declares itself are judged as before. No `deps.toml` key and no LSP option takes this value. For `deps-mcp` a set variable is a reroute: nothing is requested ([[109-mcp-server/spec#FR-020\|109 FR-020]]) | must, security |

## Amendment r8: logins for operator indexes (#2666)

`deps-lsp` and `deps-cli` send a login to an index the operator named (FR-016, FR-025, FR-029, FR-033). For these indexes it supersedes FR-011, NFR-001, FR-018, the userinfo rule of FR-017 and the credential exclusions of r5 and r6. A workspace-declared index, and an index named by a file that is not operator-owned, still get none. Approved by the user.

| ID | Requirement | Priority |
|----|------------|----------|
| FR-034 | URL userinfo SHALL be split off an operator index URL into the login: the URL, `Debug`, notices, logs, output, routing keys and the disk cache never hold the secret, and a credentialed response is not persisted. Undecodable userinfo, and userinfo in `PUB_HOSTED_URL`, names no index. Two settings naming one URL with different logins keep the packages unresolved. For `deps-lsp` and `deps-cli` a public PyPI URL with userinfo is the public index and the login is never sent; an adapter that reads no login treats it as a reroute | must, security |
| FR-035 | The login SHALL be taken in this order: URL userinfo; the tool's own settings (`PDM_PYPI_USERNAME`/`PDM_PYPI_PASSWORD`, `pypi[.name].username`/`password` of PDM, `UV_INDEX_<NAME>_USERNAME`/`PASSWORD`); netrc; `keyring`. PDM takes the user name and the password each from its variable, else from its file. A password in the URL is final. A URL user without one is completed as its tool does it: uv takes the password of settings that name the same user; PDM takes its settings' user name and password in place of the URL's, and a password set without a user name completes the URL user only once netrc and `keyring` have not. A Gradle mirror and a Pipenv index use netrc, Pipenv nothing else. Bundler, Composer and Maven use the URL login only; Dart accepts none. A user name without a password SHALL take the password from a netrc entry, `default` included, whose login equals that user, else from `keyring`, and be sent with an empty password when neither has it. With an unreadable netrc it is sent so, except that a uv search makes no request; under `authenticate = "always"` it is not sent without a password. pip and PDM also take a netrc entry of another user, which these adapters do not | must |
| FR-036 | Netrc is an absolute `NETRC` outside the workspace, else `~/.netrc` (`~/_netrc` on Windows), the `default` entry honoured. No file, no matching entry or a comment-only file is no login; an unreadable or malformed file, or `NETRC` inside the workspace, is unavailable: the index is asked without a login and a refusal says so. An index that only a file can name which a variable points at (`XDG_CONFIG_HOME`, `PIP_CONFIG_FILE`, `UV_CONFIG_FILE`, `APPDATA`, `LOCALAPPDATA`), lying under the outermost folder that holds a checked project and not the home directory, takes the netrc `machine` entry of its host but never the `default` one, `keyring` under its URL and host only, and no login from `UV_INDEX_<NAME>_*` or `PDM_PYPI_*` variables. Naming the same index in the environment lifts this | must, security |
| FR-037 | `keyring` SHALL be asked when `UV_KEYRING_PROVIDER`, `PIP_KEYRING_PROVIDER` or the same key of an operator-owned file says `subprocess`, `import` or `auto`; for pip and PDM also when nothing is set, which only `deps-lsp` honours (a password prompt can be answered there). A project file can only disable it. PDM has no such setting of its own and follows pip's, so `PIP_KEYRING_PROVIDER=disabled` turns `keyring` off for PDM too. uv's `authenticate = "never"` sends no login, `"always"` with none sends no request | must |
| FR-038 | The service names are the index URL as the setting spells it, with or without a trailing `/`, then `host[:port]`, then the URL spelled the other way, then `pdm-pypi-<name>` for PDM. Under pip and PDM `keyring` is asked only after a `401`, and a lone user or token is first sent with an empty password; under uv it is asked before the request for a user without a password and under `authenticate = "always"`. One retry per request, only after `401`, only with a login that request did not carry. A netrc login or a password the operator wrote out is final. A `401` refuses the page asked for, which for 5 minutes is answered as refused without a request. 3 different pages refused within 5 minutes pause the login for the whole index for 5 minutes; then one request goes out alone, a `401` pausing again and any other HTTP answer but `5xx` clearing the count. Until its first answer other than `401` and `5xx`, at most 3 requests carry a login, refused ones included, and the others wait; a timeout, transport error, `5xx` or dropped lookup frees its place. The first refused page of a `keyring` login runs the program once more and a different login is tried; further refused pages in the next 5 minutes keep it, unless the login is paused. A login the program gives again is not asked for again until a page is accepted with it; such a run takes nothing away, so the held login stays unless it returns a different one: a failed, locked or empty run changes nothing, and none follows a locked one or 5 of them without an accepted page. For a login the request has only just obtained, the run is made before the login is next used. Accepted limits: an index that refuses 3 or more packages to a valid login is checked only in part, with the rejected notice; a wrong login on an index that serves some pages to anyone can exceed 3 by the requests already under way; the lookups after the first 3 wait for one round trip, so an index slower than about half the lookup timeout can lose those packages in a fresh `deps-cli` run, which reports them as unchecked; once the program has given a refused login again, a later `keyring set` is noticed only after a pause or a restart, and an index holding 1 or 2 of the packages never pauses | must |
| FR-039 | `keyring` SHALL run with an empty environment plus a fixed allowlist, a `PATH` cut down to absolute entries outside the workspace, the home directory as working directory, no standard input, capped output and a 2-minute limit. No program is taken from, or through a link into, an opened folder, a judged project, the working directory, their repositories, a virtual environment kept beside one of them or in a hidden folder of it (`.venv`, `.tox`, `.pixi`) or a `node_modules` above one, and none runs before those folders are known. A service or user starting with `-` is not passed | must, security |
| FR-040 | One process runs per service and user. No entry is asked again after 5 minutes, doubling to 1 hour; a refused unlock prompt is final until restart; after 5 processes in a row without an accepted login none starts until restart. Offline mode starts none | must |
| FR-041 | A refusal notice SHALL tell apart credentials not found, credentials rejected and a login that could not be read, and in `deps-cli` name `PIP_KEYRING_PROVIDER=subprocess` when the default keyring use was skipped. A user name or token of the URL that was sent without a password and refused is reported as rejected, not as credentials not found. `deps-mcp` sends no login and its requests are unchanged | must |

## Amendment r9: several operator indexes (#2667)

`deps-lsp` and `deps-cli` search the indexes the operator's settings add, as the tool reading them would. This supersedes, for these settings only, the "unresolved" lists of r5 and r6 that name `PIP_EXTRA_INDEX_URL`, `UV_INDEX`, `UV_EXTRA_INDEX_URL` and pip and uv extra indexes. Approved by the user.

| ID | Requirement | Priority |
|----|------------|----------|
| FR-042 | The members of a search SHALL be: pip, `index-url` and every `extra-index-url` (`PIP_EXTRA_INDEX_URL`, `[global]` in an operator-owned `pip.conf`), the highest-precedence level that sets the key; uv, `UV_INDEX`, `[[index]]`, `UV_EXTRA_INDEX_URL` and `extra-index-url`, lists concatenated higher precedence first, the default index last; PDM, `pypi.url` and the stored `pypi.<name>.url`; when an operator-owned file sets `pypi.ignore_stored_index = true` and the PDM configuration names either, the PDM settings are not followed and the packages stay unresolved (sources of `pyproject.toml` apply as without it). The public index is a member unless a default index replaces it, or is listed again. One member with the public index replaced is the operator index of FR-016. Each member URL and login follows FR-017 and FR-034 to FR-040 | must, security |
| FR-043 | A search of pip or PDM SHALL ask every member and take their versions together; a version on several indexes appears once and is yanked only if every one yanks it. A `404`, and an S3 `AccessDenied` `403` (#2380), is a member without the package; any other failure of any member ends the lookup with no versions. This deliberately differs from pip and PDM, which skip a failing index (approved by the user) | must, security |
| FR-044 | A search of uv SHALL ask the members one after another and take the first that answers. The next member, the public index included, is asked only after a `404` to a request whose login was found or is known not to exist, and after a `403` from `download.pytorch.org`. A page without files is an answer. `401`, every other `403`, a server error, a timeout, a redirect off the origin, an unreadable page or an unavailable login (keyring running, failed, timed out or refused, unreadable netrc, `authenticate = "always"` without a login) ends the lookup | must, security |
| FR-045 | `[[index]]` MAY hold `name`, `url`, `default`, `explicit`, `authenticate`, `publish-url`, `cache-control` and `format = "simple"`. An `explicit = true` index is neither a member nor a setting against the public index. Any other key or value keeps the packages unresolved | must, security |
| FR-046 | Each tool whose settings say anything gives one route. Two operator indexes agree as under FR-016; two searches agree with the same members in the same order, asked the same way, with the public index the same; an index and a search never agree. Disagreement keeps the packages unresolved | must, security |
| FR-047 | A search SHALL keep the packages unresolved with: more than 8 members; one URL with two logins; a member from a file that is not operator-owned; for uv a public entry before another member, `UV_PROXY_INDEX*` or an `index-strategy` other than `first-index` (variable, `uv.toml` or `pyproject.toml`); for PDM `respect-source-order = true` in the project or a stored index with other keys than `url`, `username`, `password` and `type = "index"`; and everything r5 and r6 keep unresolved | must, security |
| FR-048 | A searched dependency moves as under FR-020, and FR-021 and FR-023 hold for it. `deps-mcp` does not search: several indexes are a reroute there ([[109-mcp-server/spec#FR-020\|109 FR-020]]) | must, security |

> [!warning] Accepted limits
> - `index-url` settings that disagree stay unresolved even where pip would take the one of higher precedence, as before this amendment.
> - Files of one precedence level that set different `extra-index-url` values for pip keep the packages unresolved.
> - While a private index of a pip or PDM search is unreachable, the public packages of the project are not checked either.

## 10. See Also

- [[constitution]] — project principles (not yet created for this project; cross-check against `.claude/rules/*.md` instead)
- [[MOC-specs]] — all specifications
- [[023-cargo-custom-registries/spec|023-cargo-custom-registries]] — the original reference implementation pattern: `DependencySource::AlternateRegistry`, `Registry::get_versions_from`/`get_latest_matching_from`, `EcosystemFormatter::can_resolve_source`, `deps_core::net_policy` host-classifier gating
- [[032-npm-npmrc-registry-support/spec|032-npm-npmrc-registry-support]] — closest analogue: the most recently shipped instance of this pattern, and the source of the shared `registries.workspace_registries` policy key this spec reuses as-is
- `.local/testing/playbooks/competitive-parity.md` — "Private/alternative registry support" row naming PyPI, Maven, NuGet, Go, Composer, and Bundler as unfiled follow-ons to the Cargo pattern
- Dependi private-registry demand evidence (different repository, links intentionally not auto-linked): `` github.com/filllabs/dependi/issues/285 ``, `` github.com/filllabs/dependi/issues/292 ``, `` github.com/filllabs/dependi/issues/293 ``
- `crates/deps-core/src/parser.rs` — `DependencySource`, `AlternateRegistry`, `CustomRegistry`, `is_version_resolvable`
- `crates/deps-core/src/registry.rs` — `Registry` trait, `get_versions_from`/`get_latest_matching_from`
- `crates/deps-core/src/net_policy.rs` — `HostClass`, `classify_host`, `RegistryAccessPolicy`, `WorkspaceRegistryAccess`
- `crates/deps-pypi/src/registry.rs` — `PYPI_BASE`, `PYPI_SIMPLE_BASE`, `SIMPLE_API_ACCEPT`, the hardcoded constants and content-negotiation pattern this spec extends
- `crates/deps-pypi/src/parser/requirements.rs` — `KNOWN_OPTIONS`, the existing `--index-url`/`--extra-index-url` token recognition this spec extends to actually capture the URL value
- `crates/deps-pypi/src/parser/pyproject.rs` — existing PEP 621/Poetry dependency parsing this spec builds `[[tool.poetry.source]]` resolution on top of
- Issue #248 — the Cargo silent-fallback-to-public-registry bug this spec's FR-006/US-005 explicitly avoid repeating for PyPI
