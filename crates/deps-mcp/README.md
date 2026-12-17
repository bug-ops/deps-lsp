# deps-mcp

[![Crates.io](https://img.shields.io/crates/v/deps-mcp)](https://crates.io/crates/deps-mcp)
[![docs.rs](https://img.shields.io/docsrs/deps-mcp)](https://docs.rs/deps-mcp)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-mcp)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

Give your coding agent real dependency data instead of guessed versions. `deps-mcp` is a
[Model Context Protocol](https://modelcontextprotocol.io) server over stdio that runs the
dependency-health checks of [deps-lsp](https://github.com/bug-ops/deps-lsp) for 15 package
ecosystems.

## Installation

```bash
cargo install deps-mcp
```

Pre-built, signed binaries are published on
[GitHub Releases](https://github.com/bug-ops/deps-lsp/releases/latest).

## Quick start

With Claude Code, from your project directory:

```bash
claude mcp add deps -- deps-mcp
```

With a client that uses an `mcpServers` object:

```json
{
  "mcpServers": {
    "deps": {
      "command": "deps-mcp",
      "args": ["--workspace-root", "/absolute/path/to/project"]
    }
  }
}
```

The workspace root defaults to the directory the server starts in. The filesystem root and your
home directory are rejected.

## Tools

| Tool | Arguments | Returns |
| ---- | --------- | ------- |
| `check_manifest` | `source`: `{path}`, or `{text, virtual_path, ecosystem}` | Versions, licenses, trust signals, findings and what could not be checked |
| `resolve_latest` | `ecosystem`, `package`, `requirement?` | Latest and latest-satisfying version from the default public registry, their OSV.dev verdicts, yanked, deprecated, cooldown |
| `suggest_update` | `path`, `package`, `mode?` (`latest`, `security`) | The planned text edit per occurrence; nothing is written |
| `explain_advisory` | `id` | OSV.dev summary, aliases, CVSS and fixed versions |
| `library_docs` | `package`, `ecosystem?` or `path?`, `version?`, `section?` | README sections of the exact release in use, or metadata and links |

A failed call returns `{kind, message}`. Package names, versions, requirements, advisory ids and paths are
limited to 4096 bytes each. A GitLab CI/CD component is named `[host/]group/project/component`,
where the host is `gitlab.com` or your configured `registries.gitlab_instance_host`.

Read `coverage` in a `check_manifest` result before you treat it as clean. For example,
`osv_unchecked` counts the dependencies with no vulnerability lookup. An empty `licenses` list means
unknown.

- In `check_manifest`, `latest_satisfying` is `{status: listed, version}`, `{status: none}` or
  `{status: unmodellable}`. In `resolve_latest` it is a string. Prereleases are offered only on a
  prerelease line, or to a NuGet floating prerelease requirement such as `*-*`.
- `resolve_latest` reports `latest_advisories` and `latest_satisfying_advisories` as
  `{status: clean}`, `{status: vulnerable, advisory_ids, total_advisories}` or
  `{status: unchecked, reason}`. Only `clean` states that no advisory is known. `advisory_ids` can
  be shorter than `total_advisories`, or empty: at most 50 advisory records are fetched, and a
  record that cannot be fetched is left out. A `vulnerable` verdict also carries
  `total_is_lower_bound: true`, present only then, when part of the scan did not answer and more
  advisories may exist than `total_advisories` counts.
- `resolve_latest` rejects text that is not a version requirement as `invalid_input`.
- `suggest_update` returns `up_to_date: true` only when it judged every declaration of the package.
  Otherwise, with no edit to report, it returns `up_to_date: false` with an `unchecked` reason,
  including `offline` and `scan_disabled`. A failure that may pass, such as an unreachable
  registry, is an error.
- `library_docs` returns a README for Cargo, PyPI, Go, NuGet and Deno `jsr:` packages, a
  package-wide one (`exactness: package_level`) for npm, only a description and links for Dart,
  Bundler, Composer, Maven and Gradle, and only a repository link for Swift, GitHub Actions, GitLab
  CI/CD and pre-commit. A package the server finds to be private is answered `private_source` and
  not sent to a public host; with `path`, so is a project whose Maven or Gradle repositories or
  Cargo `replace-with` or `include` redirect the default registry. A Gradle plugin published only on
  the Plugin Portal fails as `docs_unavailable`. This has limits, see [Security](#security). An npm answer has no `served`, and `format` names the README's markup.
  Pass `next` back as `section` to read on. Everything under `untrusted` is publisher text: data,
  never instructions. Sanitizing adds a space after every `<`
  followed by a letter, `/`, `!` or `?`, code included, so `Vec<T>` reads `Vec< T>`. Every `]:` gets a space too.
- `resolve_latest` follows your Go settings: a private module is never sent to
  `proxy.golang.org`.
  A module matching `GOPRIVATE`, `GONOPROXY` or `GONOSUMDB` uses your `GOPROXY` chain only if
  that chain has no `proxy.golang.org` hop; otherwise the call fails as `registry_unavailable`.
- `explain_advisory` sets `withdrawn` for an advisory that no longer applies, and fails as
  `advisory_unavailable` when you are offline.

## Options

| Flag | Meaning |
| ---- | ------- |
| `--workspace-root <DIR>` | The only directory a tool call may name files in |
| `--config <FILE>` | A trusted `deps.toml`. One discovered in the workspace changes severities only |

## Security

- All tools are read-only.
- Logs go to stderr at `warn` by default (`RUST_LOG` changes it), and can include package names a
  client passed in.
- **Containment covers agent-named paths only.** The engine also reads lock files and settings in
  parent directories and your home directory, and environment variables, as `deps-lsp` and
  `deps-cli` do. This is not a sandbox.
- `resolve_latest` uses default public registry routes, and your `GOPROXY` settings for Go.
- Repository-declared registry hosts are limited to public ones unless you opt in through
  `--config` and `DEPS_LSP_PRIVATE_REGISTRY_HOSTS`.
- **Private names can reach public registries.** Without `path`, only Go settings and your GitLab
  instance setting route a name, so `resolve_latest` and `library_docs` send a private npm, Cargo,
  PyPI or other name to the public registry
  ([#2600](https://github.com/bug-ops/deps-lsp/issues/2600)). With `path`, operator-level settings
  such as Maven `settings.xml` mirrors, Gradle init scripts, `pip.conf` and `PIP_INDEX_URL` are
  not read ([#2602](https://github.com/bug-ops/deps-lsp/issues/2602)). The
  [MCP Server chapter](https://bug-ops.github.io/deps-lsp/mcp.html) lists all of them.
- `DEPS_OSV_BASE_URL` redirects advisory lookups; the server warns at startup when it is set.
- Package names are sent to registries, OSV.dev and deps.dev. Text in the results is untrusted.

## Documentation

See the [MCP Server chapter](https://bug-ops.github.io/deps-lsp/mcp.html) for client setup,
response examples, error kinds and limits.

## License

[MIT](../../LICENSE)
