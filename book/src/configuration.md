# Configuration

`deps-lsp` is configured entirely through LSP `initializationOptions` (and updated live via
`workspace/didChangeConfiguration`) — there is no separate config file. The
[README](https://github.com/bug-ops/deps-lsp#readme) shows the most commonly changed options
inline; this page is the exhaustive reference for every section and option.

For the inlay hint icons and the hover/diagnostic/code lens text conventions those options
control, see [Conventions](cross-ecosystem/conventions.md).

## Configuration Reference

| Section | Option | Default | Description |
| --------- | -------- | --------- | ------------- |
| `inlay_hints` | `enabled` | `true` | Show inline version annotations next to each dependency |
| `inlay_hints` | `up_to_date_text` | `"✅"` | Text shown when the dependency is up to date |
| `inlay_hints` | `needs_update_text` | `"❌ {}"` | Text shown when an update exists; `{}` is replaced with the latest version |
| `cold_start` | `enabled` | `true` | Load previously opened files from disk at startup so features work before the editor sends `didOpen` |
| `cold_start` | `rate_limit_ms` | `100` | Minimum delay in milliseconds between cold-start registry fetches for the same URI |
| `cache` | `enabled` | `true` | Whether the HTTP entry-map cache is used at all; `false` fetches fresh on every request and never stores. Overridden to behave as `true` while `network.offline` is set |
| `cache` | `fetch_timeout_secs` | `5` | Per-package fetch timeout (1-300 seconds) |
| `cache` | `max_concurrent_fetches` | `20` | Concurrent registry requests (1-100) |
| `cache` | `persistence` | `"disk"` | `"disk"` also keeps public registry responses in your OS cache directory so they survive a restart; `"memory"` touches no cache directory; see [Disk cache](#disk-cache) |
| `loading_indicator` | `enabled` | `true` | Show loading feedback during fetches |
| `loading_indicator` | `fallback_to_hints` | `true` | Show loading in inlay hints if LSP progress unsupported |
| `loading_indicator` | `loading_text` | `"..."` | Text shown during loading (max 100 chars) |
| `code_lens` | `enabled` | `true` | Show the "Update N outdated dependencies" code lens, and (GitHub Actions/GitLab CI, gated additionally by `diagnostics.mutable_ref_pin_enabled`) the bulk "Pin N {noun} to commit SHA" code lens |
| `code_lens` | `scoped_updates` | `false` | Show up to three more lenses next to "Update N outdated dependencies": `(patch only)`, `(minor and patch)` and `(major only)`. A lens appears only when it would update at least one dependency. Each runs `deps-lsp.updateAllOutdated` with a `scope` argument (`patch`, `minor_and_patch` or `major`) and is the editor counterpart of [`deps-cli update --only`](cli.md#selecting-one-semver-level---only). An exact pin is classified without a lock file; a range requirement with no lock file entry is left out of the scoped lenses because its update size is unknown. Peer ranges are never part of any lens |
| `diagnostics` | `outdated_severity` | `"hint"` | Severity for the outdated-version diagnostic |
| `diagnostics` | `unknown_severity` | `"warning"` | Severity for an unresolvable/unknown package or version |
| `diagnostics` | `yanked_severity` | `"warning"` | Severity for the [yanked-version diagnostic](cross-ecosystem/yanked-and-vulnerabilities.md#yanked-version-diagnostic) |
| `diagnostics` | `unsatisfiable_severity` | `"warning"` | Severity for the [unsatisfiable-requirement diagnostic](cross-ecosystem/version-diagnostics.md#unsatisfiable-version-requirement) |
| `diagnostics` | `deprecated_severity` | `"warning"` | Severity for the [package-deprecation diagnostic](cross-ecosystem/version-diagnostics.md#package-deprecation-diagnostics-issue-205) |
| `diagnostics` | `mutable_ref_pin_severity` | `"hint"` | Severity for the [mutable-ref-pin diagnostic](cross-ecosystem/ci-pinning.md#mutable-ref-pin-diagnostic-issue-473-634) (GitHub Actions/GitLab CI) |
| `diagnostics` | `sha_comment_mismatch_severity` | `"warning"` | Severity for the [SHA-comment-mismatch diagnostic](ecosystems/github-actions.md#comment-mismatch-diagnostic-issue-1722) (GitHub Actions or GitLab CI/CD SHA pin whose `# tag` comment is not that commit's tag) |
| `diagnostics` | `unknown_ref_severity` | `"warning"` | Severity for the [unknown-ref diagnostic](ecosystems/github-actions.md#unpublished-refs-and-the-unknown-ref-diagnostic-issue-1766) (GitHub Actions or GitLab CI/CD tag pin whose ref is a full release no published tag matches); no on/off toggle |
| `diagnostics` | `mutable_ref_pin_enabled` | `true` | Turns the mutable-ref-pin diagnostic and its bulk code lens off entirely — unlike the other diagnostics, severity alone cannot silence it |
| `diagnostics` | `vulnerabilities_enabled` | `true` | Whether OSV.dev-backed vulnerability diagnostics run at all |
| `diagnostics` | `suppress` | `[]` | List of `{ package, kinds }` rules that silence diagnostics per package; see [Suppressing diagnostics per package](#suppressing-diagnostics-per-package) |
| `diagnostics` | `ignore` | `[]` | List of package patterns whose outdated, deprecated, yanked and license diagnostics and inlay hint are all hidden; see [Suppressing diagnostics per package](#suppressing-diagnostics-per-package) |
| `freshness` | `enabled` | `true` | Treat a "latest" version still inside its cooldown window as [held](cross-ecosystem/version-diagnostics.md#release-age-holds): flagged in hover, not written by updates |
| `freshness` | `cooldown_secs` | `259200` | Cooldown window in seconds (3 days), clamped to 0-30 days |
| `freshness` | `honor_native_cooldown` | `true` | Honor the package manager's own release-age window (independent of `enabled`; a held version is [not written](cross-ecosystem/version-diagnostics.md#release-age-holds)): Cargo's `min-publish-age` from the repository's `.cargo/config.toml`, npm's `min-release-age`/`before` from the root `.npmrc`, pnpm's `minimumReleaseAge` from `pnpm-workspace.yaml`, Bun's `[install] minimumReleaseAge` from `bunfig.toml`, uv's `exclude-newer` / `exclude-newer-package` from `uv.toml` or `[tool.uv]`; `false` ignores them all. See [Cargo's Publish-Age Window](ecosystems/cargo.md#cargos-publish-age-window-min-publish-age), [npm's Release-Age Windows](ecosystems/npm.md#release-age-windows) and [uv's Release-Age Window](ecosystems/pypi.md#uvs-release-age-window-exclude-newer) |
| `registries` | `workspace_registries` | `"public_only"` | Which workspace-declared registry index hosts are ever fetched, across every ecosystem (Cargo's `.cargo/config.toml`/`[source]`, npm's `.npmrc`, PyPI's `--index-url`/Poetry/uv sources, NuGet's `NuGet.Config`, Swift's `registries.json`) — `"public_only"`, `"off"`, or `"all"`. A registry you declared yourself is exempt: Go's `$GOENV` `GOPROXY`, your user `~/.npmrc`, your user-profile `NuGet.Config` and your user-level `registries.json`, and any repository URL equal to one of them, ignore this setting (see [Operator-owned registries](#operator-owned-registries)). See [Cargo Custom/Private Registries](ecosystems/cargo.md#customprivate-registries), [npm Custom/Private Registries](ecosystems/npm.md#customprivate-registries), [PyPI Custom/Private Indexes](ecosystems/pypi.md#customprivate-indexes), [Go GOPROXY/GOPRIVATE Support](ecosystems/go.md#goproxygoprivate-support), [NuGet Private/Custom Feeds](ecosystems/nuget.md#privatecustom-feeds), and [Swift Package Registries](ecosystems/swift.md#package-registries-se-0292). |
| `registries` | `nuget_user_profile_sources` | `false` | Whether a NuGet user-profile-tier `NuGet.Config` source with no repo-declared counterpart becomes a routing hop (`AlternateRegistry`-sourced — OSV/deps.dev/hover-trust suppressed for it), instead of only ever supplying credentials for a matching repo-declared source; see [NuGet Private/Custom Feeds](ecosystems/nuget.md#privatecustom-feeds) |
| `registries` | `swift_keychain_credentials` | `"disabled"` | `"enabled"` also reads macOS Keychain credentials for user-declared Swift SE-0292 registries (may show a macOS access prompt; ignored by `deps-cli`); see [Swift macOS Keychain credentials](ecosystems/swift.md#macos-keychain-credentials) |
| `registries` | `swift_scm_to_registry` | `"disabled"` | `"from_xcode"` follows the Xcode default (macOS, read once at startup); `"replace"` looks up each eligible Swift `url:` dependency in your trusted user-level default registry (SE-0292 `identifiers` endpoint, credentials stripped from the URL) and shows that registry's versions when exactly one identity matches; see [Replacing Source Control with a Registry](ecosystems/swift.md#replacing-source-control-with-a-registry-issue-1757) |
| `registries` | `gitlab_instance_host` | `""` | The self-hosted GitLab instance host that a `project:` include and a `$CI_SERVER_FQDN`-relative `component:` include resolve against, which never receives `GITLAB_TOKEN` (the token goes only to `gitlab.com` or the host in the `GITLAB_TOKEN_HOST` environment variable). Unset (`""`) means neither form is version-resolved; see [GitLab CI/CD Self-Hosted Instances](ecosystems/gitlab-ci.md#self-hosted-instances) |
| `registries` | `gradle_remote_scripts` | `"fail_closed"` | How Gradle handles remote `apply from:` script URLs (`://`) that are not fetched (`"fail_closed"` default, or `"ignore_unfetched"`). Under `"fail_closed"`, any remote `apply from:` (literal or template-expanded) causes public dependency lookups for that build to be withheld so private coordinates are not leaked; `"ignore_unfetched"` logs one warning without withholding public lookups. See [Maven & Gradle](ecosystems/maven-gradle.md#non-registry-dependency-sources-maven) |
| `network` | `offline` | `false` | Block every outbound registry/OSV/GitHub request; already-cached data still serves, uncached dependencies show an offline marker |
| `supply_chain` | `enabled` | `true` | Show the [OpenSSF Scorecard/build-provenance hover line](cross-ecosystem/yanked-and-vulnerabilities.md#supply-chain-trust-signal-issue-543) (also returned by [`deps-mcp`](mcp.md) `check_manifest`), backed by deps.dev requests; `false` disables the requests and the section entirely |
| `license_policy` | `allow` | `[]` | SPDX identifiers a dependency's license must include at least one of, when non-empty; produces a WARNING diagnostic otherwise. Invalid entries are dropped with a logged warning, not rejected. See [License Policy Diagnostic](cross-ecosystem/licensing.md#license-policy-diagnostic-issue-661) |
| `license_policy` | `deny` | `[]` | SPDX identifiers a dependency's license must not include any of; produces an ERROR diagnostic when matched (wins over `allow`). Invalid entries are dropped with a logged warning, not rejected. See [License Policy Diagnostic](cross-ecosystem/licensing.md#license-policy-diagnostic-issue-661) |
| `typosquat` | `enabled` | `false` | Whether the [typosquat-similarity diagnostic](cross-ecosystem/typosquat-detection.md) runs at all — opt-in, backed by deps.dev's v3alpha `GetSimilarlyNamedPackages`/`GetDependents` endpoints |
| `gossip` | `enabled` | `false` | Whether [deps.dev GOSSIP signals](cross-ecosystem/gossip-signals.md) (Dynamic Cooldown, low-usage) are fetched at all — opt-in, because dependency names and version numbers are sent to deps.dev's v3alpha `findingsbatch` endpoint; see [What Is Sent to deps.dev](cross-ecosystem/gossip-signals.md#what-is-sent-to-depsdev) |

### Suppressing diagnostics per package

`diagnostics.suppress` is a list of rules. Each rule names a package and the diagnostic kinds to hide
for it:

```json
{
  "diagnostics": {
    "suppress": [
      { "package": "request", "kinds": ["deprecated"] },
      { "package": "@types/*", "kinds": ["outdated"] }
    ]
  }
}
```

The same rules in TOML:

```toml
[[diagnostics.suppress]]
package = "request"
kinds = ["deprecated"]
```

- `package` is an exact name or a pattern with a single leading or trailing `*` (`@types/*`,
  `*-sys`). A bare `*` is rejected. Names are compared after the ecosystem's own normalization (PEP 503
  for PyPI).
- `kinds` is a non-empty subset of `deprecated`, `outdated`, `yanked` and `license`. There is no
  `vulnerability` kind: advisories cannot be suppressed, because editor workspace settings can be
  written by the repository. The one exception is that `deprecated` also hides that package's RustSec
  "unmaintained" advisory.
- A suppressed package is still fetched and checked for every kind you did not list.
- An invalid rule (unknown kind, empty `kinds`, bare `*`, `*` in the middle of a pattern, unknown key)
  rejects the whole configuration and keeps the previous one.
- `deps-cli check` honors the rules from an explicit `--config` only; the `suppress` and `ignore`
  lists of an auto-discovered `deps.toml` are dropped with a warning.
- The rules apply to hover (`deprecated` hides the deprecation section, `license` the license
  section), the inlay hint (`outdated` renders it as up to date), and the "Update N outdated" code
  lens and update-all command (`outdated` excludes the package). Per-dependency code actions are not
  affected. The "+N more advisories" line can still count a hidden unmaintained advisory.

To skip a package entirely, list it under `diagnostics.ignore`:

```json
{ "diagnostics": { "ignore": ["request", "@types/*"] } }
```

```toml
[diagnostics]
ignore = ["request", "@types/*"]
```

`ignore` takes the same patterns as `package` above and hides all four kinds, the inlay hint, and the
package from the update lens and update-all. It never hides vulnerability, quarantined,
unknown-package, unsatisfiable or typosquat diagnostics, nor the mutable-ref-pin,
SHA-comment-mismatch and unknown-ref diagnostics. When a package matches both `ignore` and a
`suppress` rule, `ignore` wins.

### Exempting an advisory (operator file)

Per-package suppression never hides a vulnerability, because workspace settings can be written by
the repository you open. To accept a specific advisory yourself, create an exemption file in your
own user config directory:

- Linux: `$XDG_CONFIG_HOME/deps-lsp/advisory-exemptions.toml` (default `~/.config/deps-lsp/`)
- macOS: `~/Library/Application Support/deps-lsp/advisory-exemptions.toml`
- Windows: `%APPDATA%\deps-lsp\advisory-exemptions.toml`

```toml
[[advisory]]
id = "GHSA-xxxx-yyyy-zzzz"      # an advisory id or any of its aliases (CVE-..., RUSTSEC-...)
reason = "Not reachable: we never call the vulnerable parser; tracked in JIRA-123"
expires = "2027-03-31"          # optional, inclusive, UTC; an expired entry is ignored
```

- `reason` is required (1 to 500 characters, no control characters). Unknown fields, duplicate ids,
  more than 1024 entries, or a file over 64 KiB make the whole file invalid.
- The file is read once when the server starts; restart the language server after editing it. A
  malformed file is ignored (nothing is exempted) and the server shows a warning.
- Each dependency with exempted advisories gets one information diagnostic, for example
  `1 advisory exempted by operator config: GHSA-xxxx-yyyy-zzzz`, so exemptions stay visible.
- Confirmed-malware advisories (`MAL-` records) can never be exempted.
- A file located inside an open workspace folder is refused with a warning, because a repository
  can point `XDG_CONFIG_HOME` at itself. Opening your config directory as a workspace therefore
  disables exemptions.
- There is no `deps.toml` or editor-settings key for this.
- Inlay hints and the vulnerability quick fix follow the diagnostics: an exempted advisory raises
  no warning hint and no fix suggestion. Hover still lists every advisory for audit and marks the
  exempted ones with `exempted by operator config`.

`deps-cli check --advisory-exemptions <PATH>` takes the same file format; see the
[CLI page](cli.md#exempting-advisories).

### Editor workspace settings and trust

Editors merge project-level settings into the `initializationOptions` and
`workspace/didChangeConfiguration` payloads the server receives: Zed's `.zed/settings.json`,
VS Code's `.vscode/settings.json`, Helix's `.helix/languages.toml`, and coc.nvim's
`.vim/coc-settings.json`. The server cannot tell a repository-written value from a user-written
one, so any `registries.*` or `diagnostics.*` field can be set by a repository you open. Credentials
are therefore never bound to a settings value; they come from your process environment.

| Setting | What a repository can do with it |
|---|---|
| `registries.gitlab_instance_host` | Redirect GitLab host resolution (unauthenticated requests only). `GITLAB_TOKEN` is not sent to it unless you also export the same host as `GITLAB_TOKEN_HOST` |
| `registries.gradle_remote_scripts` | Set `"ignore_unfetched"` to stop failing closed on unfetched remote `apply from:` scripts in Gradle, allowing public dependency lookups to proceed when a remote script's repository filters are unknown |
| `registries.workspace_registries` | Set `"all"`. Alone this reaches no private host: the private hosts and CIDR ranges in your `DEPS_LSP_PRIVATE_REGISTRY_HOSTS` environment variable are the effective control. Once you export that variable, any repository you open can send unauthenticated, blind GET requests to the listed hosts, on any port. Loopback, link-local, cloud-metadata, unspecified and reserved hosts are never reachable |
| `registries.nuget_user_profile_sources` | Add user-profile NuGet sources as routing hops; credentials stay bound to the URL declared in your own user-level `NuGet.Config` |
| `registries.swift_keychain_credentials` | Trigger a macOS Keychain access prompt; the credential goes only to registries declared in your user-level `registries.json` |
| `registries.swift_scm_to_registry` | Send the repository URLs of your `Package.swift` dependencies (userinfo, query and fragment removed) to the default registry in your user-level `registries.json`; a registry declared by the repository is never asked |
| `diagnostics.vulnerabilities_enabled`, `network.offline` | Hide vulnerability findings or all registry data in the editor |
| `cache.persistence` | Turn the [disk cache](#disk-cache) back on after you set `"memory"` in your user settings, or turn it off. It cannot change where the cache directory is |
| `diagnostics.suppress`, `diagnostics.ignore` | Hide deprecated, yanked, outdated and license findings (and a package's unmaintained advisories) for chosen packages. They can never hide vulnerability, quarantined, unknown-package, unsatisfiable or typosquat diagnostics |

> **Warning:** If your editor lets a repository's settings change the server's environment or
> binary (for example Zed's `lsp.<id>.binary`), that is already code execution under the
> editor's own trust prompt, which this server cannot guard against.

### Private registry allowlist

`registries.workspace_registries = "all"` allows public hosts plus the hosts listed in the
`DEPS_LSP_PRIVATE_REGISTRY_HOSTS` environment variable (read by both `deps-lsp` and `deps-cli`;
there is no settings or config-file field for it). It is a comma-separated list of CIDR ranges
(`10.0.0.0/8`), bare IPs and exact lowercase host names (`registry.corp.internal`, punycode for
non-ASCII), for example `DEPS_LSP_PRIVATE_REGISTRY_HOSTS=10.20.0.0/16,registry.corp.internal`.

- The setting is repository-controllable, so the variable, not the setting, is the effective
  control. List registry hosts or narrow CIDRs only; never a broad range.
- An allowlisted host is reachable on **any port**.
- Prefixes shorter than `/8` (IPv4) or `/16` (IPv6), ports, paths, wildcards, brackets, zone ids
  and userinfo are rejected. Because of the `/16` minimum, a unique-local (`fc00::/7`) range must be
  listed as a `/48` or longer prefix (for example `fd12:3456:789a::/48`), not as `fc00::/7`.
- A CIDR cannot name a host by its DNS name. A declared `*.internal`, `*.local` or single-label
  host (`https://nexus/`) is accepted when the list contains at least one CIDR, and then only
  connects if it resolves into a listed CIDR; list the host name itself to vouch for it regardless
  of the address it resolves to. One bad entry invalidates the whole variable (nothing is allowed) and the
  server warns once without echoing the value. Unset, empty, `0` and `false` mean no private host.
- With `"all"` but no valid variable the server behaves like `"public_only"` and shows a warning
  once per change.
- The GitHub Action needs the variable in the step's `env:`.

When a registry host is blocked by the access policy, the hint that suggests
`workspace_registries = "all"` and `DEPS_LSP_PRIVATE_REGISTRY_HOSTS` is not shown at `"off"` or for a host refused under every policy (loopback, link-local,
cloud-metadata), where the allowlist cannot help.

### Operator-owned registries

One rule decides, for Cargo, Go, npm, NuGet and Swift, whether a registry URL is yours or the
repository's. A URL is **operator-owned** (trusted) exactly when it equals a URL declared in a
file you own, whichever file in the repository declared it:

| Ecosystem | Your file |
|---|---|
| Cargo | `$CARGO_HOME/config.toml` `[registries]` and `[source]` `sparse+` registries, and the `CARGO_REGISTRIES_<ALIAS>_INDEX` variables |
| Go | `$GOENV` (default `os.UserConfigDir()/go/env`) `GOPROXY` |
| npm | `~/.npmrc` `registry=` and `@scope:registry=` (after `${VAR}` expansion) |
| NuGet | the user-profile `NuGet.Config` `<packageSources>` (not a source you removed or disabled there) |
| Swift | the user-level `registries.json` |

An operator-owned URL skips `registries.workspace_registries` entirely, **including `"off"`**, and
is fetched over the same system-proxy path as the public registries. It may resolve to a private
address under `"public_only"`: you wrote the URL, and a repository cannot make a file of yours
vouch for another address. The never-a-registry floor still applies (loopback, link-local,
cloud-metadata, unspecified and reserved hosts are refused under every setting).

Equality is per URL, not per host. A repository that names your host with a different path
(`https://npm.corp.example/team-b` against your `https://npm.corp.example/team-a`) is
workspace-declared and stays subject to the policy and the direct connection.

A file counts as yours only when it is located through your home directory or an **absolute**
`GOENV`, `XDG_CONFIG_HOME`, `APPDATA` or `CARGO_HOME`. `GOENV=off` disables the Go file. An empty value is unset. A relative `GOENV` finds no Go file
(no fallback to the default), a relative `XDG_CONFIG_HOME` is skipped (NuGet then uses its
home-based defaults, Swift treats its user tier as unusable), and a relative home directory is
treated as none. An absolute `GOENV` or `XDG_CONFIG_HOME` exported by repository-scoped tooling (direnv,
mise, a per-project editor environment) is part of your environment and counts as yours: keep that
tooling's own trust prompt enabled.

Cargo decides egress by the same rule and decides the credential separately: a registry token is
bound to the URL your `$CARGO_HOME/config.toml` or `CARGO_REGISTRIES_*` variables declare it for,
and is sent to that URL only (never to any other), whichever alias, `registry-index` or `[source]`
chain names it. A repository alias that names one of your URLs therefore gets your URL's trust (the
policy is skipped) and your token for that URL; it cannot redirect the token elsewhere. Every
`CARGO_REGISTRIES_*_INDEX` variable counts, whether or not the manifest references its alias. A
relative `CARGO_HOME` is ignored, and a `$CARGO_HOME` registry on a loopback or
link-local host is now rejected like the other ecosystems' (the never-a-registry floor).

**Redirects.** A request that carries a credential header never leaves its origin. An anonymous
fetch from an operator-owned npm, Go or Cargo registry *may* follow a redirect to another origin,
because proxies such as Athens in redirect mode and Artifactory redirect to object storage on
purpose; hops to never-a-registry hosts and https downgrades are still stopped. A hop stopped for a
credential-bearing or origin-confined request is logged as a warning (once per origin pair);
anonymous stops are silent. NuGet and Swift keep their anonymous fetches origin-confined by choice.
A credential written into a registry URL itself (a query or path token) is not a header and is not
confined, so the client sends no `Referer` and the URL is never handed to a redirect target.

An index or mirror that your settings put **in place of** a public registry (PyPI, pub.dev,
Packagist, rubygems.org, Maven Central) is a different rule, described in
[Your own index or mirror](cli.md#operator-index). `deps-cli` and `deps-lsp` send it
[your login](cli.md#operator-index-logins).

### Proxies and guarded registry traffic

Registry requests that the access policy guards (hosts declared by the workspace and pinned
registries) connect **directly** by default and bypass the system and `HTTP(S)_PROXY` proxy.
[Operator-owned registries](#operator-owned-registries) (the `$GOENV` `GOPROXY`, your user
`~/.npmrc`, your user-profile `NuGet.Config`) follow your proxy like the public registries. The connect-time SSRF guard checks the address a host actually resolves to,
and a proxy would hide that address from it. Public default registries (crates.io, npm, PyPI and
so on) keep using your proxy.

If a system proxy is detected, the server says so once at startup: `deps-lsp` logs a warning and
shows a `window/showMessage` warning, and `deps-cli` prints one line on stderr. To route guarded
traffic through the proxy as well, set:

```bash
DEPS_LSP_WORKSPACE_REGISTRY_PROXY=proxy
```

Any other value, including unset, keeps the direct default. The variable is read from the
environment only, never from settings, so a repository cannot change it. With it set, a proxy
whose own host is `localhost` or a private name works on every tier.

Routing through a proxy is weaker than the direct default:

- **Weaker check.** The server cannot see the address the proxy connects to. It resolves the target
  host itself and checks that answer against the policy first, but DNS can rebind between this local
  check and the proxy's own lookup.
- **Local DNS is required.** On a network whose local DNS cannot resolve external names, every
  guarded request fails at that check (fail closed), even though the proxy could have reached the host.
- **Same-host redirects only.** Cross-host redirects are stopped, so a registry that redirects to a
  CDN host fails to resolve versions.

Blocked or unreachable guarded hosts fail after a **15 second connect timeout**. In the GitHub
Action, set the variable in the step's `env:`.

`GITLAB_TOKEN` is sent only to `gitlab.com`, or to the single host named by the
`GITLAB_TOKEN_HOST` environment variable when set (for example `GITLAB_TOKEN_HOST=gitlab.mycorp.dev`).
An invalid `GITLAB_TOKEN_HOST` disables the token entirely. See
[GitLab CI/CD Self-Hosted Instances](ecosystems/gitlab-ci.md#self-hosted-instances).

## Full Example

```json
{
  "inlay_hints": {
    "enabled": true,
    "up_to_date_text": "✅",
    "needs_update_text": "❌ {}"
  },
  "diagnostics": {
    "outdated_severity": "hint",
    "unknown_severity": "warning",
    "yanked_severity": "warning",
    "unsatisfiable_severity": "warning",
    "deprecated_severity": "warning",
    "mutable_ref_pin_severity": "hint",
    "sha_comment_mismatch_severity": "warning",
    "unknown_ref_severity": "warning",
    "mutable_ref_pin_enabled": true,
    "vulnerabilities_enabled": true,
    "suppress": [],
    "ignore": []
  },
  "freshness": {
    "enabled": true,
    "cooldown_secs": 259200,
    "honor_native_cooldown": true
  },
  "cache": {
    "enabled": true,
    "fetch_timeout_secs": 5,
    "max_concurrent_fetches": 20,
    "persistence": "disk"
  },
  "loading_indicator": {
    "enabled": true,
    "fallback_to_hints": true,
    "loading_text": "..."
  },
  "cold_start": {
    "enabled": true,
    "rate_limit_ms": 100
  },
  "code_lens": {
    "enabled": true,
    "scoped_updates": false
  },
  "registries": {
    "workspace_registries": "public_only",
    "nuget_user_profile_sources": false,
    "gitlab_instance_host": "",
    "swift_keychain_credentials": "disabled",
    "swift_scm_to_registry": "disabled",
    "gradle_remote_scripts": "fail_closed"
  },
  "network": {
    "offline": false
  },
  "supply_chain": {
    "enabled": true
  },
  "license_policy": {
    "allow": [],
    "deny": []
  },
  "typosquat": {
    "enabled": false
  },
  "gossip": {
    "enabled": false
  }
}
```

## Notes and Caveats

> **Note:** `diagnostics.outdated_severity`, `diagnostics.unknown_severity`,
> `diagnostics.unsatisfiable_severity`, and `diagnostics.yanked_severity` are all honored
> end-to-end. The yanked diagnostic fires in two independent cases (never both at once for the
> same dependency): (1) the dependency's in-use version — lock-file-resolved, or an exact pin such
> as `requirements.txt`'s `==1.2.3` — is itself reported as yanked/deprecated/retracted, supported
> for **Cargo, npm, PyPI, Bundler, and Dart**; or (2) the dependency's declared version
> *requirement* (a range) is currently satisfiable only by yanked versions, even with no lock file
> at all. See [Yanked Version Diagnostic](cross-ecosystem/yanked-and-vulnerabilities.md#yanked-version-diagnostic)
> for exact semantics and per-ecosystem coverage of each case (RubyGems cannot be detected by
> either mechanism, since its registry omits yanked versions from the list entirely rather than
> flagging them).

> **Note:** `diagnostics.deprecated_severity` flags a dependency whose *package* — not a specific
> version — is reported as deprecated/abandoned (`This package is deprecated: <reason>`), with a
> matching hover section and, for Composer, NuGet and Dart packages naming a successor, a "Replace with X" quick
> fix. Currently sourced from **npm**'s `deprecated` field, **Composer**'s `abandoned` field,
> **NuGet**'s registration `deprecation` object, **Dart**'s `isDiscontinued` flag (worded
> `This package is discontinued`) and **PyPI**'s PEP 792 `project-status` (`deprecated` or
> `archived`). See [Package Deprecation Diagnostics](cross-ecosystem/version-diagnostics.md#package-deprecation-diagnostics-issue-205)
> for the full ecosystem coverage table and how this differs from the yanked diagnostic above.

> **Note:** `diagnostics.mutable_ref_pin_severity` flags a **GitHub Actions or GitLab CI**
> dependency pinned to a mutable ref (a tag, e.g. `actions/checkout@v4`, or a GitLab `component:`
> pinned via `~latest`/a partial version) instead of a full commit SHA — a supply-chain hardening
> recommendation independent of the outdated-version check above (a dependency can be both up to
> date *and* mutable). Comes with a "Pin `<name>` to commit SHA" quick fix, and a bulk "Pin N
> {noun} to commit SHA" code lens batching every resolvable one in the document, when the commit
> SHA is already known (GitHub Actions rewrites the ref to `<sha> # <tag>`; GitLab CI rewrites to a
> bare `<sha>`). Set `diagnostics.mutable_ref_pin_enabled` to `false` to turn both the diagnostic
> and the bulk lens off entirely — unlike the other diagnostics above, severity alone cannot
> silence it. See [Mutable-Ref-Pin Diagnostic](cross-ecosystem/ci-pinning.md#mutable-ref-pin-diagnostic-issue-473-634)
> and [Bulk "Pin All to SHA" Code Lens](cross-ecosystem/ci-pinning.md#bulk-pin-all-to-sha-code-lens-issue-633-generalized-cross-ecosystem-in-640)
> for full details.

> **Note:** The release-freshness signal applies uniformly across all ecosystems — there is no
> per-ecosystem override. Coverage depth varies with what each registry exposes (e.g. Deno's
> `jsr:` specifiers get full coverage at no extra request cost; Swift, GitHub Actions, and
> Maven/Gradle have partial coverage since their APIs don't expose per-version publish dates
> directly). Go release dates are
> [fetched through the public proxy only](ecosystems/go.md#release-dates-and-the-freshness-cooldown).
> See [Swift/GitHub Actions Release-Freshness Coverage](ecosystems/swift.md#release-freshness-coverage-shared-with-github-actions)
> and [Maven/Gradle Release-Freshness Coverage](ecosystems/maven-gradle.md#release-freshness-coverage)
> for per-ecosystem details.

> **Note:** `network.offline` blocks every outbound request the server makes (registry, OSV
> vulnerability, and GitHub tags), across every ecosystem. Already-cached data keeps serving; an
> uncached dependency shows an offline marker in inlay hints, and hover appends a footer stating
> that version *and* vulnerability data were not checked. Toggling it via
> `workspace/didChangeConfiguration` takes effect immediately, with no editor restart. A change
> to `diagnostics.*` (for example `vulnerabilities_enabled` or a `*_severity`) republishes
> diagnostics for every open document, so clients that only receive `publishDiagnostics` (no
> `workspace/diagnostic/refresh` support) do not keep stale diagnostics.

> **Note:** The supply-chain trust signal only appears for **npm, Cargo, Go, Maven, Gradle,
> PyPI, Bundler, and NuGet** (Composer, Dart, and Swift have no deps.dev coverage) and only for a
> dependency with a concrete in-use version — a lock-file-resolved version, or an exact
> requirement pin. It shows the linked source repository's OpenSSF Scorecard score and the
> resolved version's SLSA/attestation provenance status; a Scorecard fetched via a
> package-self-reported (rather than attested) repository link is marked `*(self-reported repo)*`.
> Informational only — a low score never becomes a diagnostic. See
> [Supply-Chain Trust Signal](cross-ecosystem/yanked-and-vulnerabilities.md#supply-chain-trust-signal-issue-543)
> for the full details.

> **Note:** `license_policy` diagnostics only fire for dependencies this feature already has
> license data for — **Composer, Dart, Swift, Deno, and Gradle**. This list is a snapshot, not a
> designed-in limit: any ecosystem whose registry client gains a `license:` field on its version
> type joins the diagnostic set automatically, with no further code changes required. Gradle's
> Maven Central POM licenses are free text (e.g. `"The Apache Software License, Version 2.0"`),
> not SPDX identifiers, so they are normalized against a known-variant table before evaluation —
> the table covers the common Apache/MIT/BSD/GPL/LGPL/AGPL/EPL/MPL/CDDL/ISC families but is not
> exhaustive. A free-text license the table doesn't recognize is never falsely flagged, but it is
> also **not enforced** — it is silently excluded from evaluation rather than guessed at, the same
> as a dependency with no license data at all. A dependency with no known license is never treated
> as a violation. `allow`/`deny` take exact, case-insensitive SPDX identifiers only — no
> `AND`/`OR`/`WITH` expression parsing. See
> [License Policy Diagnostic](cross-ecosystem/licensing.md#license-policy-diagnostic-issue-661)
> for matching rules and precedence.

> **Tip:** Increase `fetch_timeout_secs` for slower networks. The per-dependency timeout prevents
> slow packages from blocking others. Cold start support ensures LSP features work immediately
> when your IDE restores previously opened files.

### Registry response cache

The server keeps registry responses so that a package you already looked up is not downloaded
again. They live in memory, and responses from public registries are also written to a
[disk cache](#disk-cache) that survives a restart. The `cache` section controls both:

| Option | Effect |
| ------ | ------ |
| `enabled` | `true` (default) stores responses; `false` fetches on every request and stores nothing |
| `fetch_timeout_secs` | How long one package's lookup may take before the editor falls back to what it already has |
| `max_concurrent_fetches` | How many registry requests one document runs in parallel |
| `persistence` | `"disk"` (default) or `"memory"`; any other value is rejected |

How the cache behaves while a process runs:

- **A response fetched by this process is re-checked on every use.** The server asks the registry whether the data changed (a conditional request using the response's
  `ETag` or `Last-Modified`); an unchanged answer is a small `304` reply and the stored body is
  reused.
- **A failed re-check does not blank the editor.** If the registry is slow or unreachable, the
  last stored response is shown instead of an error.
- **The cache is bounded.** It holds at most 1000 responses and 64 MiB in total; a single
  response over 8 MiB is used but not stored. When full, the oldest entries are dropped first.
- **Offline mode reads from it.** With `network.offline = true` nothing is fetched and only
  stored responses are shown, from memory or from the disk cache (see the note above).
- **`enabled = false` turns off both**, in `deps-lsp` and `deps-cli`: nothing is stored in memory
  or on disk, and nothing is read back. `network.offline = true` overrides it, so stored responses
  stay usable offline.

```json
{
  "cache": { "enabled": true, "fetch_timeout_secs": 10 }
}
```

### Disk cache

Reopen your editor, or run `deps-cli check` twice in a row, and the second start does not ask the
registries again for what was stored a few minutes earlier. This matters most for GitHub-sourced
pins: without a token, GitHub allows 60 requests per hour.

You do not have to configure anything. `deps-lsp` and `deps-cli` share one cache:

| Platform | Location |
| -------- | -------- |
| Linux and other Unix | `$XDG_CACHE_HOME/deps-lsp/`, or `~/.cache/deps-lsp/` |
| macOS | `~/Library/Caches/deps-lsp/` (`XDG_CACHE_HOME` is not read) |
| Windows | `%LOCALAPPDATA%\deps-lsp\` |

**First run.** Nothing is created at startup. The directory appears with the first response worth
keeping, and the log names it once (`using the disk cache`).

**How old can restored data be?** A response read back from disk is used without any request for
**10 minutes** after the registry last confirmed it. After that it is re-checked like any other,
and a response older than 7 days is never used. So after a restart, a release or a yank from the
last 10 minutes can be invisible until the window ends. After a crash or power loss, a response
written just before it can count as slightly newer than it is.

**What is written.** Only anonymous `https` responses from the public hosts `deps-lsp` knows
(crates.io, npm, PyPI, the Go proxy, RubyGems, pub.dev, Maven Central, Google Maven, the Gradle
Plugin Portal, Packagist, NuGet, JSR, `api.github.com` and `gitlab.com`). Never written:

- anything fetched with a credential, including every request made with `GITHUB_TOKEN` or
  `GITLAB_TOKEN`;
- private, self-hosted and workspace-declared registries;
- OSV.dev and deps.dev answers, and search results;
- a response over 8 MiB.

The cache holds at most 64 MiB and 2048 files.

> **Privacy:** the cache records which public packages you looked up. A response is not used after
> 7 days, but an expired file is removed only when the cache is next read or written. If you stop
> using `deps-lsp`, delete the directory yourself. To record nothing, set `cache.persistence` to
> `"memory"`.

> **Warning:** never cache or restore the `deps-lsp` cache directory across trust boundaries, for
> example with `actions/cache` in a `pull_request_target` workflow, or on a shared runner. A
> restored file is trusted like one this machine wrote, so whoever produced it can decide which
> versions you are shown. In CI, use `--cache-persistence memory`.

**Turn it off.**

```json
{
  "cache": { "persistence": "memory" }
}
```

In a `deps.toml` passed with `--config` it is `[cache] persistence = "memory"`, and `deps-cli`
also takes [`--cache-persistence memory`](cli.md#cache-between-runs). In the editor the change
applies at once; files already written stay until you delete them.

**Start over.** Delete the `deps-lsp` directory from the table above. It holds only cached
responses, so nothing else is lost.

**Network filesystems.** The 10-minute window relies on file modification times. This was measured
only against test servers running in containers on the same machine as the clients: a Linux client
(kernel 7.0.14) with Samba and the Linux kernel NFS server, and a macOS 27.2 client (Apple silicon)
with Samba. "Samba" below means 4.15.13, 4.17.12, 4.19.5, 4.22.11, 4.23.8 and 4.25.1.

| Where the cache directory is | What to do |
| ---------------------------- | ---------- |
| macOS SMB share (SMB 3.1.1 with these Samba versions; 3.0 and 2.1 with 4.22.11) | Keep the disk cache on: entry times are kept. With default mount modes, read the note below |
| Linux SMB mount with private modes, for example `dir_mode=0700,file_mode=0600` (SMB 3.1.1 with these Samba versions; 3.0 and 2.1 with 4.22.11) | Keep the disk cache on: entry times are kept |
| Linux SMB mount with default modes | Nothing to do: the disk cache turns itself off and logs one warning |
| Linux NFSv3 or NFSv4.2 (default options, `noac`, `actimeo=0` or `600`) | Keep the disk cache on: times are kept exactly |

**macOS default mount modes.** The disk cache stays on, unlike on a Linux mount with default modes.
The privacy check sees only the permissions the client reports: the Mac shows `0700`, while the test
server stored the same files as `755` and `744`. If other accounts can reach those files on the
server, set `"memory"`.

**A second client** sharing the directory can briefly read an entry's previous time after it changes.
On Linux SMB, with default mount options as well as with `nostrictsync`, this lasted as long as that
client kept re-opening the file (over 90 seconds in the tests). With `cache=loose` or `actimeo=60`,
it read the previous time right after the change and the current one when checked 65 seconds later,
so expect a delay of about a minute. On NFS with `actimeo=600`, a plain `stat` showed the previous
time until the attribute cache expired, while opening the file showed the current one. The previous
time makes an entry look older, never newer, so it does not extend the 10-minute window.

Anything else is unverified. That includes Windows SMB clients (such as redirected home folders),
Windows Server, NAS appliances, macOS as the file server, NFS on macOS, Samba 4.13 and older,
Kerberos mounts, other macOS releases or SMB client settings (such as signing or encryption), other
Linux kernels, x86_64 clients, real networks, and clients whose clock differs from the server's. Set
`"memory"` there. These cases are tracked in
[#2264](https://github.com/bug-ops/deps-lsp/issues/2264).

**When the directory cannot be used** (no `HOME`, a read-only or full disk, a directory owned by
another user or open to others), the cache stays in memory for that run. A single warning is
logged; nothing is reported in the editor and `deps-cli` exit codes do not change.

macOS reports a full SMB share as `Device not configured (os error 6)` (`ENXIO`), not as a full
disk. On macOS the cache treats that error like a full disk: after 8 consecutive failed writes it
logs one warning and keeps the cache in memory for the rest of the session
([#2265](https://github.com/bug-ops/deps-lsp/issues/2265)). The same error also means a vanished
device, so an outage that lasts for 8 consecutive writes turns the disk cache off until you
restart the server.

### Slow or unreachable registries

Hover and code actions wait only a bounded time for a registry answer, then fall back to what is
already cached, so a registry outage never freezes the editor.

- **Shared waits.** Concurrent hovers and code actions for the same package share one registry
  lookup instead of each starting their own.
- **Failure memo.** After a lookup fails or times out, repeat requests for that package answer
  immediately from the degraded view (no live version data, no speculative quick fixes) until the
  memo expires.
- **Endpoint circuit breaker.** Once two *different* packages are slow on the same registry
  endpoint with no answer from it in between, hover skips that endpoint for 30 seconds, then lets
  one probe request through. A single slow package never trips it, and any registry answer
  (including a genuine "not found") keeps it closed. A hover that waits on a request another
  fetch already sent to the endpoint (a shared NuGet service index, a GitHub repository fetch)
  counts the time that request has been unanswered during its own wait.

The breaker is keyed by the real network path, not the ecosystem. One dead npm scope, Maven
repository, NuGet feed or alternate Cargo index does not block the public packages in the same
manifest, and two manifests that use the same dead registry share one breaker.
