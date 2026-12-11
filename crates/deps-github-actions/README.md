# deps-github-actions

[![Crates.io](https://img.shields.io/crates/v/deps-github-actions)](https://crates.io/crates/deps-github-actions)
[![docs.rs](https://img.shields.io/docsrs/deps-github-actions)](https://docs.rs/deps-github-actions)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-github-actions)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

GitHub Actions workflow dependency support for deps-lsp.

This crate is part of the [deps-lsp](https://github.com/bug-ops/deps-lsp) workspace. It
provides parsing and registry integration for `.github/workflows/*.yml`/`*.yaml` workflow
files and `action.yml`/`action.yaml` composite/Docker/JS action manifests (a repository root
or `.github/actions/<name>/`, issue #706), and implements `deps_core::Ecosystem`. The same parser, registry and diagnostics also serve
`.pre-commit-config.yaml` through the `PreCommit` flavor, exposed by the
[`deps-precommit`](../deps-precommit) crate.

## Features

- **Event-driven YAML parsing** — `yaml-rust2`'s `MarkedEventReceiver` API tracks every
  `uses:` step individually with its own position, so two occurrences of the same action
  pinned at different refs get distinct, independently editable ranges
- **Full pin-style coverage** — tag (`@v4`, `@v4.2.0`), commit SHA (`@<40hex>`, optionally
  annotated `# vX.Y.Z`), and branch (`@main`) refs, plus recognition (without version
  resolution) of local composite actions (`./local`) and Docker image refs (`docker://...`)
- **Reusable workflows** — remote `owner/repo/.github/workflows/x.yml@ref` calls are
  version-checked, SHA-pinnable and updated like steps; both latest and older update / OSV fix
  targets are checked so targets lacking the called path are withheld
- **GitHub Actions lock file (`actions.lock`)** — refs covered by `actions.lock` are exempt from
  `mutable-ref`, missing refs emit `unlocked-action`, moved mutable locked tags emit
  `moved-locked-tag`, and transitive `actions.lock` entries are OSV-scanned
- **GitHub tags API registry** — per-repository tag/commit-SHA cross-reference, with
  request coalescing so N workflows referencing the same action on a cold cache issue one
  fetch, not N, and a local rate-limit gate that stops hammering GitHub once a 403 is seen
- **SHA-pin-aware code actions** — updating a `@<sha> # vX.Y.Z` pin writes both a new SHA
  and its matching tag comment, never silently downgrading a SHA pin to a bare tag; quoted and
  flow-style SHA pins are rewritten too, keeping their quotes/braces and trailing comment
- **SHA-pin classification through the tag index** — a full-SHA pin is classified against the
  repository's release tags: on the latest release's commit is up to date, at an older tag or on
  no release tag (from a complete tag list) is outdated and re-pinned to the latest release's SHA
- **OSV scanning** — OSV.dev does not version-match the `GitHub Actions` ecosystem, so advisories
  are fetched by canonical name and matched locally; SHA pins and floating tags (`@v4`) resolve
  through the tag index, and every release tag on the pinned commit is checked
- **Mutable-ref-pin security diagnostic** (issue #473) — a tag-pinned `uses:` step (e.g.
  `@v4`) gets an additive, independent diagnostic recommending SHA pinning, plus a "Pin to
  commit SHA" quick fix rewriting it to `@<sha> # <tag>` when the tag's commit is already
  known; on by default, configurable via `mutable_ref_pin_severity`/`mutable_ref_pin_enabled`
- **SHA-comment-mismatch diagnostic** (issue #1722; shared with GitLab CI/CD) — a `@<sha> # vX` pin whose comment is
  provably not that commit's tag gets a warning diagnostic and hover note; severity via
  `sha_comment_mismatch_severity`
- **Unknown-ref diagnostic** (issue #1766; shared with GitLab CI/CD) — a tag pin that is a full
  release (`@4.3.1`, `@v4.3.10`) no published tag matches gets a warning diagnostic and an
  unresolved status; a partial ref that may be a branch (`@v1`, `@v3-node20`) is reported only
  when a rationed background branch check confirms it is neither a tag nor a branch (`@v40`);
  severity via `unknown_ref_severity`
- **Commit lineage** (issue #1725; shared with GitLab CI/CD) — a commentless SHA pin that the
  forge proves descends from the latest release and is on the default branch is up to date, shown
  as `commit N ahead of latest release` in hover and skipped by update-all
- **Bulk "Pin all to SHA" code lens** (issue #633) — a "Pin N actions to commit SHA" lens
  applies the per-step quick fix above to every resolvable mutable-tag step in one edit,
  reusing the same `TagIndex` lookup at zero additional network cost
- **Release-freshness signal (partial)** (issue #486) — `GithubActionsRegistry::fetch_versions`
  (invoked by the `Registry` trait impl when
  freshness rendering is enabled) attaches GitHub Release publish timestamps to
  tag-derived versions via the shared `deps_core::github::ReleaseDatesCache` (also used
  by `deps-swift`), memoized behind a TTL; requires `GITHUB_TOKEN` and covers only
  versions with a matching GitHub Release (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/github-actions.html#release-freshness-coverage-shared-with-swift))
- **No downgrades** — for a ref newer than the latest release, "Update to" offers only newer releases
- **Skipped-declaration warnings** — a malformed declaration or a wrong-typed dependency section is reported as a warning instead of being dropped silently

## Installation

```toml
[dependencies]
deps-github-actions = "8.0"
```

> [!IMPORTANT]
> Requires Rust 1.98 or later.

## Usage

```rust
use deps_github_actions::{parse_workflow_yaml, GithubActionsRegistry};
use std::sync::Arc;

let result = parse_workflow_yaml(content, &uri)?;
let registry = GithubActionsRegistry::new(Arc::new(deps_core::HttpCache::new()));
```

## Pin contract

| `uses:` form | `version_range` spans | `version_requirement()` | `version_literal()` |
|---|---|---|---|
| `actions/checkout@v4` | `v4` | `v4` | `None` |
| `…@v4.2.0` / `…@4.2.0` | the tag | same | `None` |
| `…@<40hex> # v4.2.0` | `<40hex> # v4.2.0` | `v4.2.0` (from the comment) | the raw span |
| `…@<40hex>` (no comment) | `<40hex>` | `<40hex>` | `None` |
| `…@main` | `main` | `main` | `None` |
| `./local`, `docker://x:1` | `None` | `None` | `None` |

The SHA-with-comment row is load-bearing: the comment is treated as the declared intent
(Dependabot/Renovate always write it), so the shared "is this up to date" comparison works
against the tag with zero SHA-to-tag network resolution.

## Known limitations

- Branch refs have no resolvable version — no outdated diagnostic, no inlay hint, and no
  rewrite (a branch pin is never turned into a version)
- A SHA pin is classified only once the repository's tag index is loaded; while it is cold, or
  when the index was truncated by the 30-page fetch cap, a SHA missing from it stays unverified
  rather than being called outdated
- The check that a called workflow or action path exists at a candidate release tag is skipped
  offline or when rate-limited
- The publish-date/freshness signal requires `GITHUB_TOKEN`: without it, the second
  `/releases` fetch is skipped and hover/completion omit publish ages (the tags fetch
  itself still works unauthenticated)
- Package-name completion is unimplemented (`search()` always returns empty): GitHub has
  no action-specific search endpoint cheaper than repository search, and querying it per
  keystroke would burn the 60 req/hour unauthenticated budget fast
- The unauthenticated GitHub API budget (60 req/hour) is per-IP and shared with any
  `deps-swift` traffic in the same process; set `GITHUB_TOKEN` to raise it to 5000 req/hour
- The mutable-tag "Pin to commit SHA" quick fix is withheld for a quoted `uses:` value
  (`uses: "actions/checkout@v4"`) — the ref sits inside the quotes there, and appending
  `# <tag>` would corrupt the value instead of adding a YAML comment; the diagnostic still
  fires, just without the automated fix
- Both the mutable-tag "Pin to commit SHA" quick fix and the bulk "Pin all to SHA" lens are withheld
  for a `uses:` step written in YAML flow style (`{uses: actions/checkout@v4, with:
  {node: 20}}`) — appending `# <tag>` would comment out the rest of the flow collection
  and produce invalid YAML; block-style steps (the common case) are unaffected

## License

[MIT](../../LICENSE)
