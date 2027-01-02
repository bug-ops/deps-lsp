# deps-lsp

[![Crates.io](https://img.shields.io/crates/v/deps-lsp)](https://crates.io/crates/deps-lsp)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/bug-ops/deps-lsp/badge)](https://scorecard.dev/viewer/?uri=github.com/bug-ops/deps-lsp)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ)](https://codecov.io/gh/bug-ops/deps-lsp)
[![Tests](https://img.shields.io/badge/tests-14028%20passed-brightgreen)](https://github.com/bug-ops/deps-lsp/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.98-blue)](https://blog.rust-lang.org/)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](https://github.com/rust-secure-code/safety-dance/)

Know whether a dependency is safe to bump — without leaving your editor. `deps-lsp` is a
universal Language Server Protocol (LSP) server that brings hover, completion, diagnostics, and
quick fixes for outdated, vulnerable, yanked, and unsatisfiable dependencies to any manifest file,
across 15 package ecosystems: Cargo, npm, Deno, PyPI, Go, Bundler, Dart, Maven, Gradle, Swift,
Composer, NuGet, GitHub Actions, GitLab CI/CD, and pre-commit. One binary, no per-language
extensions to install and keep in sync.

![deps-lsp in action](https://raw.githubusercontent.com/bug-ops/deps-zed/main/assets/img.png)

## Features

- **Inline version awareness** — Inlay hints show at a glance which dependencies are current and
  which have a newer release, right next to the version you wrote.
- **Rich hover** — Package description, resolved vs. latest version, license, and security
  advisories, without leaving the manifest.
- **Vulnerability & license scanning** — OSV.dev-backed advisories (including transitive `actions.lock` workflows), PEP 792 quarantined package errors (`quarantined-package`), and SPDX license/policy checks
  surface as diagnostics and quick fixes, not just as a separate CI step you find out about later.
- **Supply-chain trust signal** — OpenSSF Scorecard and SLSA/attestation provenance in hover, so
  you can judge a dependency's health before pulling it in.
- **Typosquat detection** *(opt-in)* — flags a declared dependency whose name deps.dev reports as
  suspiciously similar to a much more popular package, across Cargo, npm, PyPI, Go, Bundler,
  Maven, Gradle, and NuGet.
- **Opt-in deps.dev signals** *(GOSSIP)* — with `gossip.enabled`, hover and diagnostics take the
  outdated-cooldown callout from deps.dev's Dynamic Cooldown data and add a low-usage /
  slopsquatting-risk warning for the pinned version. Package names and version numbers are then sent
  to deps.dev.
- **Safe upgrade recommendations** — every version offered as an update target is independently
  checked against OSV, so a flagged or malicious release is never suggested as a safe upgrade;
  an unresolved version placeholder (`${VAR}`, `$(VAR)`, `%VAR%`) is never overwritten by a fix, and
  a pin ahead of the latest release is not downgraded unless it is yanked.
- **Release cooldown** — where publish dates are known, a version published in the last 3 days (or
  inside your package manager's release-age window) is held back from hints, diagnostics and updates in favour of the newest
  eligible one; security fixes are still offered, with a label.
- **No silent gaps** — invalid dependency declarations that a parser has to skip are reported as
  warnings.
- **CI supply-chain pinning** — GitHub Actions (steps, reusable workflows, and `actions.lock` `unlocked-action`/`moved-locked-tag` checks) and GitLab CI/CD (`include:` and child `trigger: include:`) SHA pins are resolved through the
  repository's tag index, so a pin is checked, flagged as outdated, or re-pinned to the latest
  release's SHA, and a `# vX` comment that does not match the pinned commit is reported.
- **Lock-file aware** — Reads the version you actually have installed, not just the range you
  wrote, across every ecosystem that has a lock file (including `yarn.lock` and `bun.lock`);
  other lock entries that satisfy the range are scanned too and shown as "also locked at".
- **Unverified-registry signal** — dependencies resolved through a non-public mirror (including PyPI extra and named indexes, additive NuGet feeds, and Bundler and Composer mirrors) are marked as
  not checked for vulnerabilities instead of silently reported clean; `diagnostics.suppress`
  silences chosen diagnostics, and `diagnostics.ignore` all of a package's outdated, deprecated, yanked
  and license findings, for named packages or globs. When your own settings (such as
  `PIP_INDEX_URL` or a Maven mirror) redirect packages, they are
  [reported as unchecked](https://bug-ops.github.io/deps-lsp/cli.html#operator-registry-settings)
  and not looked up publicly. When they only replace PyPI,
  pub.dev, Packagist, rubygems.org or Maven Central with one
  [index or mirror of your own](https://bug-ops.github.io/deps-lsp/cli.html#operator-index),
  the LSP server and CLI ask it for versions over `https`, with the
  [login](https://bug-ops.github.io/deps-lsp/cli.html#operator-index-logins) your tools already use
  (URL, uv or PDM settings, netrc, keyring). They also search the
  [extra PyPI indexes](https://bug-ops.github.io/deps-lsp/ecosystems/pypi.html#several-indexes) of
  pip, uv and PDM, and read a Gradle mirror from `DEPS_LSP_GRADLE_MIRROR`.
- **One-click fixes** — Code actions to bump a version, resolve an unsatisfiable range, or patch a
  known vulnerability; code lenses batch-update outdated dependencies in the file at once (plus opt-in `code_lens.scoped_updates` lenses for patch/minor/major updates).
- **Fast** — Parallel registry fetching and aggressive caching keep hover and inlay hints
  responsive even on manifests with hundreds of dependencies.

## Supported ecosystems

| Language | Ecosystem | Manifest file |
| ---------- | ----------- | --------------- |
| Rust | Cargo | `Cargo.toml` |
| JavaScript | npm | `package.json` (including Bun catalogs), `pnpm-workspace.yaml` (catalog entries, `overrides:`), `.yarnrc.yml` (Yarn catalogs) |
| JavaScript/TypeScript | Deno (JSR/npm) | `deno.json`, `deno.jsonc` |
| Python | PyPI | `pyproject.toml`, `Pipfile`, `requirements.txt`, `constraints.txt` |
| Go | Go Modules | `go.mod` |
| Ruby | Bundler | `Gemfile` |
| Dart | Pub | `pubspec.yaml` |
| Java | Maven | `pom.xml` |
| Java | Gradle | `*.versions.toml`, `build.gradle(.kts)`, and catalogs declared in `settings.gradle(.kts)` |
| Swift | SPM | `Package.swift` |
| PHP | Composer | `composer.json` |
| C# | NuGet | `.csproj`, `.fsproj`, `.vbproj`, `Directory.Packages.props`, `Directory.Build.props`/`.targets`, `packages.config` |
| YAML | GitHub Actions | `.github/workflows/*.yml`, `*.yaml`; `action.yml`, `action.yaml` |
| YAML | GitLab CI/CD | `.gitlab-ci.yml`, `.gitlab/ci/*.yml`, `*.yaml` |
| YAML | pre-commit | `.pre-commit-config.yaml`, `.pre-commit-config.yml` |

Coverage depth (custom registries, lock file support, pseudo-versions, and other per-ecosystem
detail) is documented per ecosystem in the
[**Ecosystem Reference**](https://bug-ops.github.io/deps-lsp/ecosystems/index.html).

## Installation

### From crates.io

```bash
cargo install deps-lsp
```

> [!TIP]
> Use `cargo binstall deps-lsp` for faster installation without compilation.

### Pre-built binaries

Download from [GitHub Releases](https://github.com/bug-ops/deps-lsp/releases/latest):

| Platform | Architecture | Binary |
| ---------- | -------------- | -------- |
| Linux | x86_64 (glibc) | `deps-lsp-x86_64-unknown-linux-gnu` |
| Linux | aarch64 (glibc) | `deps-lsp-aarch64-unknown-linux-gnu` |
| Linux | x86_64 (musl) | `deps-lsp-x86_64-unknown-linux-musl` |
| Linux | aarch64 (musl) | `deps-lsp-aarch64-unknown-linux-musl` |
| macOS | x86_64 | `deps-lsp-x86_64-apple-darwin` |
| macOS | Apple Silicon | `deps-lsp-aarch64-apple-darwin` |
| Windows | x86_64 | `deps-lsp-x86_64-pc-windows-msvc.exe` |
| Windows | ARM64 | `deps-lsp-aarch64-pc-windows-msvc.exe` |

Every archive is signed with Sigstore/cosign in addition to its SHA256 checksum — see
[Verifying Release Artifacts](SECURITY.md#verifying-release-artifacts) for how to check it.

### From source

```bash
git clone https://github.com/bug-ops/deps-lsp
cd deps-lsp
cargo install --path crates/deps-lsp
```

### Building with fewer ecosystems

All 15 ecosystems are enabled by default. Build with only the ones you need via Cargo feature
flags, e.g. `cargo install deps-lsp --no-default-features --features "cargo,npm"` — the flag name
always matches the ecosystem's row in the table above (`cargo`, `npm`, `pypi`, `go`, ...). See
`crates/deps-lsp/Cargo.toml` for the full flag list.

## Usage

Run the server over stdio (typical editor integration):

```bash
deps-lsp --stdio
```

## Editor setup

Install the **Deps** extension from the Zed Extensions marketplace (Ruby support included for
`Gemfile`), then enable inlay hints and code lens in Zed settings:

```json
{
  "inlay_hints": { "enabled": true },
  "code_lens": "on"
}
```

Every other editor with an LSP client — Neovim, Helix, VS Code, Emacs, Sublime Text, Kate,
coc.nvim — works the same way: point it at `deps-lsp --stdio`. Full copy-paste config for each one
lives in the book's
[**Editor Setup**](https://bug-ops.github.io/deps-lsp/editor-setup.html#neovim) chapter.

## CLI & CI

[`deps-cli`](crates/deps-cli/README.md) runs the same dependency checks as an editor-free
command-line tool, for CI pipelines, pre-commit hooks, and shell scripts. Every verdict comes
from the identical classification function `deps-lsp` uses for its diagnostics, so a
`deps-cli check` result and an editor's diagnostics for the same manifest never disagree.

```bash
curl -fsSL https://raw.githubusercontent.com/bug-ops/deps-lsp/main/scripts/install-deps-cli.sh | sh
deps-cli check --format sarif > results.sarif
```

Or run it via Docker, no install at all:

```bash
docker run --rm -v "$PWD:/workspace" -w /workspace \
  --entrypoint deps-cli ghcr.io/bug-ops/deps-lsp-github-action:9 check
```

- **Output formats**: human-readable table (default), versioned JSON, or SARIF 2.1.0 for
  `github/codeql-action/upload-sarif`
- **`deps-cli update <MANIFEST>`**: plans and atomically writes back version-requirement edits
  for outdated (default, honoring the freshness cooldown) or OSV-vulnerable (`--security-only`)
  dependencies, with `--package`, `--only patch|minor|major`, `--dry-run`, and `--format table|json`; opt-in
  `--lockfile regenerate` re-resolves and verifies lock files with the ecosystem's own tool, and
  `--open-pr github|gitlab`, `--group` and `--close-superseded` open and tidy one PR per run — see
  [`crates/deps-cli/README.md`](crates/deps-cli/README.md#update-subcommand)
- **Advisory exemptions and native cooldown gates**: `check --advisory-exemptions <PATH>` downgrades
  operator-approved advisories to a notice (never confirmed malware), and the release-age windows of
  Cargo, npm, pnpm, Yarn, Bun and uv are honored by default (`freshness.honor_native_cooldown`)
- **[Pre-commit hook](.pre-commit-hooks.yaml)**: `deps-lsp-check`, runs `deps-cli check`
  against staged files
- **[GitHub Action](crates/github-action/README.md)**: a Docker-based action wrapping
  `deps-cli check --format sarif`, leaving `upload-sarif` to your own workflow

See [`crates/deps-cli/README.md`](crates/deps-cli/README.md) for other install options
(`cargo install`, pre-built binaries, from source), the full flag reference, `deps.toml` schema,
and exit-code contract.

## AI agents (MCP)

[`deps-mcp`](crates/deps-mcp/README.md) is a
[Model Context Protocol](https://modelcontextprotocol.io) server that lets a coding agent use the
same checks instead of guessing versions, and read the documentation of the version in use.

```bash
cargo install deps-mcp
claude mcp add deps -- deps-mcp   # Claude Code, from your project directory
```

Other clients start `deps-mcp --workspace-root <project directory>` over stdio. It offers five
read-only tools:

- **`check_manifest`**: outdated, yanked, vulnerable and license findings for a manifest file or
  unsaved text
- **`resolve_latest`**: the latest version of a package, optionally satisfying a requirement, from
  the default public registry, with the OSV.dev verdict on each pick; `path` applies a
  subproject's configuration
- **`suggest_update`**: the edit that would update one dependency, without writing it
- **`explain_advisory`**: the details of an OSV.dev advisory
- **`library_docs`**: the README, or metadata and links, of the exact dependency version your
  project uses

> [!IMPORTANT]
> The workspace root confines only the paths the agent names. The engine still reads lock files,
> registry settings and environment variables outside it, as `deps-lsp` does.

> [!WARNING]
> `resolve_latest` and `library_docs` withhold names that your project or package-manager settings
> route away from the public registry, but they cannot see every source. A corporate mirror makes
> them withhold public names too. See
> [private names](https://bug-ops.github.io/deps-lsp/mcp.html#private-names).

Client configuration and security details are in the book's
[**MCP Server**](https://bug-ops.github.io/deps-lsp/mcp.html) chapter.

## Configuration

`deps-lsp` is configured through LSP `initializationOptions` — no separate config file. A typical
setup only touches a handful of options:

```json
{
  "inlay_hints": { "enabled": true },
  "diagnostics": { "outdated_severity": "hint", "vulnerabilities_enabled": true },
  "freshness": { "enabled": true, "cooldown_secs": 259200 },
  "gossip": { "enabled": false },
  "typosquat": { "enabled": false },
  "network": { "offline": false },
  "license_policy": { "allow": [], "deny": [] }
}
```

Every section, option, default, and edge case — including the inlay hint icon legend and the
hover/diagnostic text conventions — is documented in the book's
[**Configuration**](https://bug-ops.github.io/deps-lsp/configuration.html#configuration-reference)
chapter.

### Disk cache

Public registry responses are kept in your OS cache directory and reused for up to 10 minutes after
their last validation, so reopening the editor or re-running `deps-cli` right away does not spend
your request quota again. Stored responses are not used after 7 days, but the files, which name the public
packages you looked up, are removed only when the cache is next read or written. Never cache or
restore this directory across trust boundaries, and use `--cache-persistence memory` in CI.
To keep everything in memory, set `{ "cache": { "persistence": "memory" } }`, or pass
`--cache-persistence memory` to `deps-cli`. See
[Disk cache](https://bug-ops.github.io/deps-lsp/configuration.html#disk-cache).

### GitHub API token

Some ecosystems (Swift, GitHub Actions) resolve versions via the GitHub API, which is limited to
**60 requests/hour** without authentication. Set `GITHUB_TOKEN` to raise the limit to **5,000
requests/hour**:

```bash
export GITHUB_TOKEN=$(gh auth token)   # or an expiring fine-grained PAT, no extra permissions required
```

The token also raises the allowance for GitHub Actions branch checks and commit-lineage checks (`unknown-ref` for refs like `@v40`, SHA pins ahead of the latest release); set it in CI for `deps-cli check --fail-on unknown-ref`.

Prefer a short-lived token (the GitHub Actions job token, or a fine-grained personal access token
with an expiry date): `api.github.com` does not yet negotiate post-quantum TLS.

### GitLab API token

Set `GITLAB_TOKEN` to a GitLab Personal or Project Access Token to raise GitLab CI/CD's
unauthenticated rate limit and access private projects. It is sent as `PRIVATE-TOKEN` only to
`gitlab.com` (default) or, for a self-hosted instance, to the host named by `GITLAB_TOKEN_HOST` —
never to a host taken from editor settings:

```bash
export GITLAB_TOKEN=glpat-...
export GITLAB_TOKEN_HOST=gitlab.mycorp.dev   # self-hosted only; omit for gitlab.com
```

### Private registries and proxies

Repository settings alone never reach private registry hosts: `registries.workspace_registries = "all"`
only reaches hosts and CIDR ranges you list in the `DEPS_LSP_PRIVATE_REGISTRY_HOSTS` environment
variable. Registry traffic for repository-declared hosts bypasses the system proxy unless you set
`DEPS_LSP_WORKSPACE_REGISTRY_PROXY=proxy`. Go modules honour `GOPROXY`, `GOPRIVATE`, `GONOPROXY`,
`GOSUMDB` and `GONOSUMDB` from the process environment, and Swift `url:` dependencies can resolve
through a registry with the opt-in `registries.swift_scm_to_registry`. Details are in the book's
[**Configuration**](https://bug-ops.github.io/deps-lsp/configuration.html) chapter.

## Development

Requires Rust 1.98+ (Edition 2024). See [CONTRIBUTING.md](CONTRIBUTING.md) for the full setup, the [MSRV policy](CONTRIBUTING.md#msrv-policy),
build, test, and lint commands, and the book's
[**Architecture Overview**](https://bug-ops.github.io/deps-lsp/architecture.html#the-ecosystem-trait)
for how the `Ecosystem` trait ties ecosystem crates into the LSP server, the workspace's
[project structure](https://bug-ops.github.io/deps-lsp/architecture.html#project-structure), and
its
[performance characteristics](https://bug-ops.github.io/deps-lsp/architecture.html#performance).

`deps-core`'s public trait signatures are typed directly against pre-1.0 `tower-lsp-server` types,
which has consequences for anyone implementing `Ecosystem` outside this workspace — see the book's
[**Versioning Policy**](https://bug-ops.github.io/deps-lsp/architecture.html#versioning-policy).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup, style, and testing expectations.

## License

[MIT](LICENSE)

## Acknowledgments

Inspired by:

- [crates-lsp](https://github.com/MathiasPius/crates-lsp) — Cargo.toml LSP
- [dependi](https://github.com/filllabs/dependi) — Multi-ecosystem dependency management
- [taplo](https://github.com/tamasfe/taplo) — TOML toolkit
