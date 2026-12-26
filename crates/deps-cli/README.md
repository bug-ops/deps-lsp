# deps-cli

[![Crates.io](https://img.shields.io/crates/v/deps-cli)](https://crates.io/crates/deps-cli)
[![docs.rs](https://img.shields.io/docsrs/deps-cli)](https://docs.rs/deps-cli)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-cli)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

Run deps-lsp's dependency-health checks from the command line, in CI, or in a shell script —
no editor required.

This crate is part of the [deps-lsp](https://github.com/bug-ops/deps-lsp) workspace. `deps-cli
check` walks a workspace, routes every manifest it finds through the same 15-ecosystem
classification pipeline (`deps-engine`) that powers `deps-lsp`'s hover and diagnostics, and
reports outdated/yanked/vulnerable/unsatisfiable/deprecated/license/mutable-ref-pin/
sha-comment-mismatch findings as a table, as JSON, or as SARIF 2.1.0, with a CI-friendly exit
code. `deps-cli update` is the write-back counterpart: it plans and applies
version-requirement edits to one manifest.

> [!IMPORTANT]
> `deps-cli` implements no classification logic of its own — every verdict comes from the exact
> function `deps-lsp` calls for its LSP diagnostics, so a `deps-cli check` result and an editor's
> diagnostics for the same manifest never disagree.

## Features

- **Security-hardened workspace walk** — routes every discovered file through the same
  `EcosystemRegistry` the LSP server uses, across all 15 supported ecosystems (Cargo, npm,
  PyPI, Go, Bundler, Dart, Maven, Gradle, Swift, Composer, NuGet, Deno, GitHub Actions,
  GitLab CI/CD, pre-commit). `check` does **not** honor `.gitignore`/`.ignore` by default, because in a CI
  gate (`git checkout && deps-cli check .` against an untrusted fork PR) both files are
  attacker-controlled input — a one-line addition to either would otherwise silently remove a
  manifest from the scan with no warning and exit code `0`. A compiled-in denylist
  (`node_modules`, `target`, `vendor`, `.venv`, and other common dependency/build/VCS
  directories) still keeps the scan fast and on-signal without depending on either file. Pass
  `--respect-gitignore` to restore standard `.gitignore`/`.ignore` awareness when scanning a
  target you trust as much as your own `deps.toml`. A manifest reachable only through a
  symlink is detected and reported the same way regardless of this flag; pass
  `--follow-symlinks` to also resolve and scan it, bounded so it can never escape the walked
  root or loop forever.
- **Table, JSON, or SARIF output** — a human-readable table (default) grouped by file and
  severity, a versioned JSON document for machine consumption, or a SARIF 2.1.0 document for
  `github/codeql-action/upload-sarif` and other SARIF consumers
- **Configurable failure policy** — `--fail-on` picks which finding categories make the run
  exit non-zero, so a pipeline can gate on vulnerabilities without failing on merely-outdated
  dependencies
- **CI-safe by construction** — a `deps.toml` auto-discovered from the scanned repository
  itself can never weaken what `--fail-on` observes or redirect credentials to an attacker
  host; only an explicitly-passed `--config` is trusted with the full policy (see
  [Configuration](#configuration))
- **`update` subcommand** — plans and atomically writes version-requirement edits for one
  manifest's outdated or OSV-vulnerable dependencies, with `--dry-run`, `--package`
  selection, and `table`/`json` output (see [`update` subcommand](#update-subcommand))
- **OSV-checked upgrade targets** — an upgrade target (including a cooldown fallback) is
  independently OSV-verified before `update` writes it, and a flagged or unverified one is
  refused rather than silently substituted
- **Freshness cooldown** — `update` skips a version published within `freshness.cooldown_secs`
  (default 3 days) and targets the newest already-cooled-down, verified candidate instead; `check`
  judges `outdated` against that candidate. A Go or npm release whose publish time cannot be checked is
  held too
- **Package-manager release-age window** — a `latest` held back by Cargo's `min-publish-age`
  (`.cargo/config.toml`), npm's `min-release-age`/`before` (root `.npmrc`), pnpm's
  `minimumReleaseAge` (`pnpm-workspace.yaml`), Bun's `minimumReleaseAge` (`bunfig.toml`), Yarn's
  `npmMinimalAgeGate` (`.yarnrc.yml`) or uv's `exclude-newer` (`uv.toml`, `[tool.uv]`) is never
  written by a default update: `check` and `update` move to the newest eligible version, and
  `update` skips (`within-native-cooldown`, exit 0) when there is none;
  `[freshness] honor_native_cooldown = false` ignores it
- **Safe rewrites** — an unresolved version placeholder (`${VAR}`, `$(VAR)`, `%VAR%`,
  `self.version`, string interpolation) is never overwritten by a rewrite
- **Advisory exemptions** — `check --advisory-exemptions <PATH>` loads an operator-owned file of
  `[[advisory]]` entries (`id`, `reason`, optional `expires`); an exempted advisory becomes an
  informational `advisory-exempted` notice (`--fail-on other` still fails on it), and confirmed
  malware is never exemptible. A missing or malformed file exits 2
- **Offline mode** — `--offline` serves only already-cached registry data, useful for
  air-gapped CI runners or fast local iteration
- **Disk cache** — public registry responses are kept in the OS cache directory and reused for up
  to 10 minutes after their last validation. Expired entries (7 days) are removed only when the
  cache is next read or written. Never cache or restore the directory across trust boundaries;
  use `--cache-persistence memory` in CI.
  `--cache-persistence memory` (on `check` and `update`) or `[cache] persistence = "memory"` turns
  it off. See [Disk cache](https://bug-ops.github.io/deps-lsp/configuration.html#disk-cache)

## Installation

### From crates.io

```bash
cargo install deps-cli
```

> [!TIP]
> Use `cargo binstall deps-cli` for faster installation without compilation.

### Install script

```bash
curl -fsSL https://raw.githubusercontent.com/bug-ops/deps-lsp/main/scripts/install-deps-cli.sh | sh
```

Detects your OS and CPU architecture, downloads the matching release archive, verifies its
SHA256 checksum, and installs `deps-cli` to `${CARGO_HOME:-~/.cargo}/bin` (falling back to
`~/.local/bin`) — no Rust toolchain required. Pin a release with `--tag <version>` (or the
`DEPS_CLI_VERSION` env var); override the install directory with `--install-dir <dir>` (or
`DEPS_CLI_INSTALL_DIR`).

> [!IMPORTANT]
> Windows is not supported by the script — download the `.zip` release asset from the table
> below instead.

### Pre-built binaries

Download from [GitHub Releases](https://github.com/bug-ops/deps-lsp/releases/latest):

| Platform | Architecture | Binary |
| ---------- | -------------- | -------- |
| Linux | x86_64 (glibc) | `deps-cli-x86_64-unknown-linux-gnu` |
| Linux | aarch64 (glibc) | `deps-cli-aarch64-unknown-linux-gnu` |
| Linux | x86_64 (musl) | `deps-cli-x86_64-unknown-linux-musl` |
| Linux | aarch64 (musl) | `deps-cli-aarch64-unknown-linux-musl` |
| macOS | x86_64 | `deps-cli-x86_64-apple-darwin` |
| macOS | Apple Silicon | `deps-cli-aarch64-apple-darwin` |
| Windows | x86_64 | `deps-cli-x86_64-pc-windows-msvc.exe` |
| Windows | ARM64 | `deps-cli-aarch64-pc-windows-msvc.exe` |

### Docker

The [GitHub Action image](#github-action) (`ghcr.io/bug-ops/deps-lsp-github-action`) also
bundles a prebuilt `deps-cli` binary, SHA256-verified against the matching GitHub release — no
Rust toolchain, and nothing to trust beyond the image itself. Its default entrypoint is fixed to
the Action's own `check --format sarif` contract, so override it to run `deps-cli` directly:

```bash
docker run --rm -v "$PWD:/workspace" -w /workspace \
  --entrypoint deps-cli ghcr.io/bug-ops/deps-lsp-github-action:9 check
```

`linux/amd64` and `linux/arm64` only. Tags: `latest`, `X`, `X.Y`, `X.Y.Z` — see
[Image tags](../github-action/README.md#image-tags).

### From source

```bash
git clone https://github.com/bug-ops/deps-lsp
cd deps-lsp
cargo install --path crates/deps-cli
```

### As a workspace dependency

To drive the `check` pipeline programmatically (the `runtime` and `update::run` modules and
`report::inspect_manifest`):

```toml
[dependencies]
deps-cli = "9.0"
```

> [!IMPORTANT]
> Requires Rust 1.98 or later.

## Usage

```bash
# Check the current directory, human-readable table output (default)
deps-cli check

# Check specific paths
deps-cli check Cargo.toml package.json services/api/

# Fail the run only on real vulnerabilities and unsatisfiable requirements
deps-cli check --fail-on vulnerable,unsatisfiable

# Machine-readable output for a CI step that parses results
deps-cli check --format json

# SARIF 2.1.0 output for github/codeql-action/upload-sarif
deps-cli check --format sarif > results.sarif

# CI-friendly: never touch the network, use only what's already cached
deps-cli check --offline

# Loosen the freshness window for this run only
deps-cli check --cooldown 3d

# Use an explicit, fully-trusted config file
deps-cli check --config ./ci/deps-strict.toml

# Restore .gitignore/.ignore awareness (only for a fully-trusted scan target — see Features)
deps-cli check --respect-gitignore

# Resolve and scan a symlinked manifest (only for a fully-trusted scan target — see Features)
deps-cli check --follow-symlinks
```

### Exit codes

CI pipelines script against the exit code directly:

| Code | Meaning |
|---|---|
| `0` | Clean — no finding matched the `--fail-on` policy |
| `1` | Policy violation — at least one finding matched `--fail-on` |
| `2` | Execution error — a registry was unreachable, a `deps.toml`/manifest failed to parse, or a walked path was unreadable |

A real policy violation (`1`) always takes precedence over an unrelated execution error
elsewhere in the run — one malformed manifest in a large workspace never hides a genuine
`--fail-on` hit behind a less specific `2`.

### `--fail-on` categories

`outdated`, `yanked`, `vulnerable`, `unsatisfiable`, `mutable-ref`, `sha-comment-mismatch`,
`unknown-ref`, `license`, `deprecated`, `quarantined`, `unchecked`, `other`. Defaults to
`vulnerable,yanked,unsatisfiable,quarantined` when the flag is omitted. With `vulnerable` selected (including
the default), a failed or timed-out OSV query exits `1` instead of passing silently.
`unchecked` is a strict, additive gate: it exits `1` when vulnerability data was not checked for
any dependency, including one bound to a private registry, an at-least-N lock-alternative overflow or disabled scanning, and exits `2`
with `--offline`. `sha-comment-mismatch` selects SHA pins whose trailing version comment
is not confirmed by the repository's tag index; `unknown-ref` selects tag pins whose ref is a
full release, or a partial ref such as `@v40`, that is neither a published tag nor a branch (branch
checks are rationed; set `GITHUB_TOKEN`/`GITLAB_TOKEN` in CI, `--offline` skips them); neither is part
of the default policy. `other`
covers every finding that matches none of the nine specific categories and is never part of the
default policy.

**Warning:** `other` also matches informational notices, not only real problems: the offline
notice, the skipped-lookup notice for any manifest without a lock file, an unresolved
self-hosted GitLab host, the dependency-ceiling notice, and collapsed registry-fetch failures.
It therefore fails the run on any manifest without a lock file and on every `--offline` run,
and cannot target one of these findings alone.

In CI, use a short-lived `GITHUB_TOKEN` (the GitHub Actions job token, or a fine-grained personal
access token with an expiry date): `api.github.com` does not yet negotiate post-quantum TLS.

### `update` subcommand

`deps-cli update <MANIFEST>` reads exactly one manifest, plans version-requirement edits for
its outdated (default mode) or OSV-vulnerable (`--security-only`) dependencies, and writes
them back atomically — the non-interactive counterpart to `deps-lsp`'s "update all outdated"
code lens and vulnerability-fix quick action:

```bash
# Update every outdated dependency
deps-cli update Cargo.toml

# Only the named dependencies (repeatable)
deps-cli update --package serde --package tokio Cargo.toml

# Only OSV-vulnerable dependencies, targeting each advisory's own recommended fix
deps-cli update --security-only Cargo.toml

# Plan without writing, inspecting the machine-readable result
deps-cli update --dry-run --format json Cargo.toml

# Honor [update].ignore rules from an explicit config, using cached registry data only
deps-cli update --config ./ci/deps-strict.toml --offline Cargo.toml

# Also regenerate and verify the lockfile with the ecosystem's own tool
deps-cli update --lockfile regenerate Cargo.toml
```

Flags: `--package <NAME>` (repeatable), `--security-only`, `--only patch|minor|major` (writes one semver level; not with `--security-only`), `--dry-run`, `--format
table|json`, `--config <PATH>`, `--offline`, `--cache-persistence memory|disk`, `--lockfile skip|regenerate` (default `skip`), and
`--cooldown <DURATION>` (under `--security-only` it does not change the fix target, but with `--lockfile regenerate` it rejects a lock-file-only move to a version inside the window), `--open-pr
github|gitlab`, `--close-superseded` (needs `--open-pr`) and `--group <NAME>`.

- **Default mode** honors the freshness cooldown (default 3 days) even with no flags: a
  version published inside the window is replaced by the newest already-cooled-down, OSV-verified
  candidate that does not drop below the in-use version (or, with no lock file, the declared
  requirement), or the dependency is skipped when none exists. A flagged or unverified
  candidate is refused and the run exits non-zero.
- **`--security-only`** rewrites to each advisory's recommended fix, independently re-verified
  against OSV, and classifies every vulnerable dependency as `applied`,
  `requires-lockfile-update`, or `unfixable`. It overrides every `[update].ignore` rule. If an OSV.dev
  query fails or times out for a dependency in scope, the run exits `2` and writes nothing. Other
  coverage gaps (for example a truncated result, an unconfirmed repository name or unknown sibling
  tags, or a declaration that could not be read) print a `notice:` on stderr and do not change the
  exit code. A Go version that declares another module path than the required one is never written,
  in either mode. When the
  declared requirement already admits the fix, `--lockfile regenerate` moves only the lock file
  (Cargo, npm, pnpm, Yarn Berry, Bun, Go, PyPI, Pipenv, Bundler, Deno, Composer, Dart, Gradle, SwiftPM; NuGet for edited pins and for lock-file-only pins of floating `*` declarations): the item becomes `applied` (exit `0`) once the lock file holds the fix
  or, for npm and pnpm, a newer in-range version that every advisory affecting the locked
  version places outside its affected ranges; otherwise it stays `requires-lockfile-update`.
- **`[update].ignore`** (`{ name = "tokio", update_types = ["major"] }`) is honored only from
  an explicit `--config <path>` — `update` never auto-discovers a `deps.toml`.
- **`--lockfile regenerate`** runs `cargo`, `npm`, `pnpm`, `yarn` (Berry), `bun`, `go`, `uv`,
  `poetry`, `pdm`, `pipenv`, `bundle`, `deno`, `composer`, `dart`/`flutter`, `dotnet`, `gradle` or `swift`
  in the manifest's directory after the write and verifies that the lockfile holds every
  applied version; the JSON report always carries a `lockfile` object. It does nothing under
  `--dry-run` or `--offline`, never creates a lockfile, and reports `unsupported` for Yarn Classic,
  Maven, NuGet plans made only of other lock-file-only pins, and the other refusals listed in the mdBook.
  No Python lock tool runs when an updated package comes from
  [your own PyPI index](https://bug-ops.github.io/deps-lsp/ecosystems/pypi.html#your-own-package-index)
  (reason `operator-index`).
  A legacy `gradle/dependency-locks` layout is migrated to `gradle.lockfile` first.
  npm, pnpm and Yarn Berry workspace members are regenerated. Run it only on repositories you trust: the tool executes repository files such as
  `.pnpmfile.cjs`, a `Gemfile` or `.cargo/config.toml`, with your full environment. On unix a
  timeout, SIGINT or SIGTERM sends SIGTERM to the tool's process group, waits 2 seconds, then
  kills the group (exit `2`, see the mdBook for the limits). Lock files are snapshotted first and
  restored after a failed run (after a timeout or interrupt on unix only).
- **`--open-pr github|gitlab`** (with `--lockfile regenerate`; not with `--dry-run` or `--offline`)
  commits the manifest and lock file change on a `deps-cli/...` branch, pushes it to `origin` and
  opens a pull request with `gh` or a merge request with `glab`. The same update set maps to the
  same branch, so a re-run while it is open writes nothing. The working tree must be clean;
  deps-cli never reads a token. Ecosystems with regeneration (see above) and ecosystems without a
  lock file are supported, including workspace members whose lock file lies inside the repository. `--close-superseded` then closes
  your earlier `deps-cli` requests the new one supersedes (every ecosystem with a comparable version
  ordering; not GitHub Actions, GitLab CI or pre-commit); see the mdBook for the full contract.
- **`--group <NAME>`** (needs `--config`, not with `--security-only`) keeps only the updates of one
  `[update.groups.<name>]` rule (`dependencies`, `patterns`, `update_types`, `dependency_type`);
  the rest are reported `skipped (outside the selected --group)`.
- **Exit codes**: `0` all selected updates applied or deliberately skipped, `1` at least one
  wanted fix could not be applied, `2` execution error (including a failed lockfile
  regeneration). A non-zero exit does not imply the
  manifest is unmodified; inspect each item's `outcome` in `--format json`.

Setting `DEPS_OSV_BASE_URL` points OSV lookups at an operator-chosen endpoint (`https`, or `http` to
a loopback IP literal); an invalid value exits `2`.

A Go scan also downloads the module list from `https://vuln.go.dev/index/modules.json` (or
`<DEPS_OSV_BASE_URL>/index/modules.json`) to find the published letter case of module paths. The
request names no module. A mirror without that file gets a warning.

See the [`update` usage](https://bug-ops.github.io/deps-lsp/cli.html#update-usage) mdBook
section for the full reference.

## Pre-commit hook

This repository ships a [`.pre-commit-hooks.yaml`](../../.pre-commit-hooks.yaml) at its root
defining a `deps-lsp-check` hook (`language: system`, `entry: deps-cli check`), per FR-017.

> [!NOTE]
> `language: system` means pre-commit does not install anything for this hook — `deps-cli`
> must already be on your `PATH`. The fastest way to get it there is the
> [install script](#installation) (`curl -fsSL .../install-deps-cli.sh | sh`); `cargo install
> deps-cli` and `cargo install --path crates/deps-cli` from a checkout also work. An earlier
> `language: rust` hook definition could not install from this repository's root at all, since
> it is a virtual workspace manifest (no `[package]`) — see
> [#1074](https://github.com/bug-ops/deps-lsp/issues/1074).

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/bug-ops/deps-lsp
    rev: <tag>
    hooks:
      - id: deps-lsp-check
```

## GitHub Action

[`crates/github-action`](../github-action/README.md) wraps `deps-cli check --format sarif` as
a Docker-based action. It writes a SARIF file but does not upload it — wire
`github/codeql-action/upload-sarif` after it in your own workflow. Pin `uses:` to a released
tag rather than `@main` — see the action's own README for why:

```yaml
- uses: bug-ops/deps-lsp/crates/github-action@v9.0.0
  id: deps-check
  with:
    fail-on: vulnerable,yanked,unsatisfiable,quarantined
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.deps-check.outputs.sarif-file }}
- name: Fail the build on a policy violation
  if: steps.deps-check.outputs.exit-code == '1'
  run: exit 1
```

The action itself only fails the job on an execution error — any exit code other than `0`
(clean) or `1` (a `--fail-on` category matched), including a `deps-cli` panic or a refused
SARIF output path. A `--fail-on` policy violation (`exit-code` `1`) does not fail the step;
`sarif-file` is usually still produced and uploaded then too, though it may be unset even at
`exit-code` `0` or `1` if the output path couldn't be written. It is your own workflow's
decision — shown above — whether to fail the build on a policy violation. See
[`crates/github-action/README.md`](../github-action/README.md) for the full input/output
reference.

> [!NOTE]
> Piping stdout directly to a file, as in `deps-cli check --format sarif > results.sarif`
> above, is at risk of truncation if `deps-cli` crashes mid-write — a partial SARIF file handed
> to `upload-sarif` fails confusingly rather than cleanly. The GitHub Action wrapper does not
> have this risk: it captures `deps-cli`'s exit code before deciding whether `sarif-file` is
> set, so a crash leaves `sarif-file` unset instead of pointing at a truncated file (#1063).
> Prefer the Action, or apply the same exit-code check yourself, when scripting
> the CLI form directly in CI.

## Configuration

`deps-cli` reuses `deps-lsp`'s own [`PolicyConfig`](../deps-core/src/policy_config.rs) schema,
loaded from a `deps.toml` file:

```toml
[diagnostics]
vulnerabilities_enabled = true
mutable_ref_pin_enabled = true

[freshness]
cooldown_secs = 259200 # 3 days, Dependabot's default

[gossip]
enabled = false # opt-in deps.dev cooldown signals (sends names and versions); explicit --config only

[update]
ignore = [{ name = "tokio", update_types = ["major"] }] # honored only via --config

[network]
offline = false

[license_policy]
allow = ["MIT", "Apache-2.0", "BSD-3-Clause"]
```

`deps-cli` looks for `./deps.toml` (relative to the walked root) when `--config` is not given. A
`deps.toml` that a Gradle settings file declares as a version catalog is skipped with a warning.

> [!WARNING]
> An auto-discovered `deps.toml` — one found by this default lookup, not passed explicitly via
> `--config` — has its `registries`, `network`, `gossip`, and `diagnostics.*_enabled` sections (and a few
> other gate-relevant fields) reset to their safe defaults before use. This is deliberate: the
> repository a CI job is checking is not a trusted source for the policy that judges it, and a
> checked-in `deps.toml` on an attacker-controlled branch must not be able to disable the check
> or redirect a registry credential to another host. Any section ignored this way is named in a
> warning on stderr. Only a config path given explicitly via `--config` (the operator's own
> choice, not the scanned repository's) is trusted in full.

## License

[MIT](../../LICENSE)
