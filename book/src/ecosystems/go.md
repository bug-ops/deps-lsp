# Go

`deps-go` provides LSP support for Go modules.

## Basics

| | |
|---|---|
| Manifest file | `go.mod` |
| Lock file (in-use version) | `go.sum` (module content-checksum lines, skipping the `/go.mod`-suffixed checksum-only lines) |
| Registry | Go module proxy — `proxy.golang.org` by default (`/{module}/@v/list`, `/{module}/@v/{version}.info`, `/{module}/@latest`) |
| Version syntax | Go's own module versioning (semver-based, including pseudo-versions like `v0.0.0-20230101000000-abcdef123456`) |

```go
require (
    github.com/gin-gonic/gin v1.9.1
)
```

Hovering a `require` line's version shows the latest module version from the proxy (unless the
requirement is [replaced or excluded](#replace-and-exclude-which-version-is-checked)) and a link
to its pkg.go.dev page; an outdated requirement gets an inlay hint and a diagnostic with an
"Update to latest version" code action. `require`/`replace`/`exclude` directives, both the
single-line and grouped `(...)` block forms, are all parsed with position tracking.

## `+incompatible` Versions

A module released at v2 or later without a `/vN` path suffix is required with `+incompatible`:

```text
require github.com/golang-jwt/jwt v3.2.1+incompatible
```

Such a version is checked like any other, including its OSV advisories. Updates keep the marker
that `go` requires: a newer v2-or-later release is written as `v3.2.2+incompatible`, while a v0 or
v1 target is written without it.

`+incompatible` is build metadata, not a pre-release marker. A `-` before it still makes the version a
pre-release: `v3.0.0-rc.1+incompatible` is a pre-release and stays hidden from stable pins and stable
"latest" picks, while `v3.2.1+incompatible` is a stable release. Pre-releases order below their release
(`v3.0.0-rc.1` < `v3.0.0-rc.2` < `v3.0.0`, with or without `+incompatible`), so the newest stable version
and the update target are chosen correctly.

## Vulnerability Matching

**Queries are not versions.** A `require` line that holds a branch name, a commit hash, `latest`
or a partial version such as `v0.33` is not scanned: it is reported as not checked until
`go mod tidy` rewrites it to a version.

**Letter case.** OSV.dev matches module paths case-sensitively, while `go.mod` can require a module
in the wrong case and still build. To find the published spelling, a Go scan downloads the module
list of the Go vulnerability database (`https://vuln.go.dev/index/modules.json`). The request names
none of your modules. Every published spelling of a required path is queried along with the one you
wrote. For a `github.com` path with uppercase letters in the owner or repository, the lowercase
spelling is queried too.

If the list cannot be downloaded from the public host, a `+incompatible` version that looks clean is
reported as not checked. Other versions are unaffected, because `go` rejects their wrong spellings
itself.

With [`DEPS_OSV_BASE_URL`](../cli.md#deps_osv_base_url) set, the list is read from
`<base>/index/modules.json` instead. A mirror should serve that file. If it does not, results are
not downgraded: `deps-cli` and `deps-mcp` print a warning when they exit, and an advisory filed under another
letter case can be missed for a `+incompatible` module.

> **Note:** a module that the Go vulnerability database does not list is queried as written, plus the
> lowercase `github.com` spelling and a few known published spellings built into `deps-lsp`. Write
> module paths as the module declares them.

## `replace` and `exclude`: Which Version Is Checked

`go.mod` findings describe the version your build selects, which is not always the one a
`require` line names:

```text
require github.com/gin-gonic/gin v1.10.1     // not judged: replaced

replace github.com/gin-gonic/gin => github.com/gin-gonic/gin v1.6.0   // v1.6.0 is checked here
```

Here the build uses `v1.6.0`, so its advisories and the outdated diagnostic appear on the
`replace` line, and nothing is reported on the `require` line.

**The target of a module `replace` is checked** like a `require`: diagnostics (vulnerability,
outdated, yanked and the rest), inlay hint, hover and the per-line code actions. This applies
when the replacement is in effect for at least one `require` in the file.

**A replaced or excluded `require` is not judged.** It gets no diagnostic, inlay hint or hover
verdict, and is never rewritten. Its hover has no **Current** or **Latest** line and says why:

- ``Replaced by `<module>` `<version>` `` when a module `replace` is in effect;
- `Excluded: the build does not use this version` when an `exclude` names it and no module
  `replace` applies.

Which directive is in effect follows the `go` command:

- a `replace` without a version on the left applies to every version of the module;
- a `replace` with a version applies to that version only, and wins over one without;
- an excluded version is never selected, so a `replace` naming that version has no effect on
  the `require` (one without a version still applies);
- replacements are not chained.

A `replace` that is in effect for no `require` (a dead one) has no findings on either side.

**Known limitations.** Apart from the `go.work` check below, only `go.mod` itself is read:

- in a `go < 1.17` file that omits transitive requirements, a `replace` of such a module has no
  findings;
- an excluded `require` with a `replace` without a version still has its target checked, even if
  nothing else keeps the module in the build.

### `go.work` replacements

A `go.work` that `use`s your module can replace a required module, and takes precedence over a
`replace` in `go.mod`. The `require` version is then neither scanned nor rewritten.

- **Replaced by another module version:** that version is the one checked, with findings on the
  module path of the `require` line. It is never rewritten from `go.mod`.
- **Replaced by a directory:** there is no version to check, so the line is reported as
  `is replaced by go.work` and counts as not checked.

```text
replace example.com/lib v1.2.0 => ../lib              // only when go.mod requires v1.2.0
replace example.com/other => example.com/fork v1.0.0  // every required version
```

A directive that names a version matches only that version, and wins over one that names none.

The nearest `go.work` above the module is used; the `GOWORK`
variable of the server or CLI process selects another file or turns the lookup `off`.

Quoted module paths and versions in `go.mod` are read like unquoted ones.

### Updating a replacement target

A replacement is a pin you chose on purpose, so only an action on that line moves it. The "Update
to latest version" and "Fix Vulnerability" code actions rewrite the version on the right of `=>`.
Bulk updates never do:

| Command | Vulnerable or outdated replacement target |
| ------- | ----------------------------------------- |
| `deps-cli check` | Reports it |
| "Update N outdated dependencies" lens | Leaves it alone and does not count it |
| `deps-cli update` | Leaves it alone, with no line in the report; the exit code is not affected |
| `deps-cli update --security-only` | For a vulnerable target with a verified fix: listed as `skipped` with the fix version as target; the exit code is not affected |

> **Warning:** `deps-cli update --security-only` can exit `0` while a replacement target is still
> vulnerable. Use [`deps-cli check`](../cli.md) as your CI gate, and edit the `replace` line (or
> use the code action) to apply the fix.

A vulnerable target without a verified fix is reported as `unfixable`, like any other dependency.

A vulnerable module pinned by a `go.work` replacement gets its own skip reason: change the `replace`
directive in `go.work`, because neither a lock-file update nor an edit of `go.mod` moves it. In
`deps-cli update --security-only --format json` its `outcome` is `skipped` (it was
`requires-lockfile-update`); the exit code is unchanged. `deps-cli check` names `go.work` and the
replaced version in each advisory message.

## Versions That Are Never Rewritten

Some versions in `go.mod` are not in use. The versions in `exclude` and on the left side of
`replace` select one specific release for the directive to act on, and a replaced or excluded
`require` is overridden, so moving any of them would change what the file does:

```text
require github.com/google/uuid v1.6.0                   // replaced below: never rewritten

exclude github.com/google/uuid v1.0.0                   // never rewritten

replace github.com/google/uuid v1.6.0 => github.com/example/uuid v1.6.1   // v1.6.0 is never rewritten
```

Those versions are also not checked:

- no dependency diagnostic of any kind (outdated, vulnerability, unknown module, failed lookup,
  deprecation, typosquat, license and so on), no inlay hint and no hover verdict (no **Current**
  or **Latest** line);
- no finding from `deps-cli check`, and no line for them in `deps-cli update --security-only`;
- the update lens, code actions and `deps-cli update` leave them as they are.

A `require` that no directive overrides is checked as usual.

## Versions That Declare Another Module Path

A published version can declare a different `module` path in its own `go.mod` than the one you
require, and `go` refuses such a requirement. `deps-cli update` (and the `suggest_update` tool of
[`deps-mcp`](../mcp.md)) reads the target version's `go.mod` before it changes a `require` line. On a
mismatch it writes nothing for that dependency, reports it as `skipped` and names the path to
require instead:

```text
the target version declares its module path as <declared>, not <required>: require <declared> instead
```

The editor applies the same rule once it has read a version's `go.mod`: it stops offering that
version as an update, and a diagnostic that recommends it adds `it declares module path <declared>`.

If the target's `go.mod` cannot be read, the check is inconclusive and `deps-cli` warns that a
target may be written unchecked.

## Release Dates and the Freshness Cooldown

A freshly tagged module release can be [held](../cross-ecosystem/version-diagnostics.md#release-age-holds)
like a release in any other ecosystem. The proxy's version list carries no dates, so `deps-go`
asks for `/@v/{version}.info` for the newest stable versions. Prereleases, pseudo-versions and
retracted versions are not dated.

**Only the public proxy is asked.** Dates are requested from a hop that is
`https://proxy.golang.org`, whether it is the built-in default or you name it in your own `GOPROXY`
chain (in the environment or with `go env -w`). No dates are requested from any other proxy, from
a hop in a `go.env` found through `PATH`, or for a private module. Those versions stay undated and
the cooldown does not hold them.

The lookup is bounded for each module:

- it walks newest first. Version order is not publish order, so after the first version older
  than the cooldown window it dates the next four stable versions as well (a backport for an
  older minor line sorts just below that point), then stops;
- it sends at most 16 requests (cached answers do not count);
- it stops at four fifths of [`cache.fetch_timeout_secs`](../configuration.md), counted from the
  start of the version fetch, including the version list and any earlier `GOPROXY` hops: 4 s at
  the 5 s default, 800 ms at the 1 s minimum (a lookup without a fetch timeout gets 800 ms);
- a failed or timed-out request ends it; inside the four-version window it marks only the rest of
  that window as unchecked.

**Limit.** A backport more than four stable versions below the first old version is never dated.
Only the per-version "Update to" code actions can offer it, without a date check; the bulk
updates ("Update N outdated dependencies", `deps-cli update`) target the newest eligible version
and are not affected.

The lookup can lengthen the fetch of a module that is not cached yet, up to that limit. A later
refresh gets further because the answers are cached.

### When a date cannot be checked

If the lookup is cut short, or the proxy's answer has no readable date, `deps-go` does not assume
the release is old enough. With the freshness cooldown on, a `latest` in that state is held:

- the diagnostic and hover say `publish time could not be checked`, and no older version is named
  as eligible;
- the "Update N outdated dependencies" lens and "Update to" code actions do not write it;
- `deps-cli update` skips the dependency and exits `0` for it;
- a security quick fix stays available and notes the unchecked publish time in its title.

An older version without a date is not offered by "Update to" either. A
[GOSSIP](../cross-ecosystem/gossip-signals.md) cooldown answer for the version takes precedence
over the missing date.

> **Note:** The date the proxy reports is the commit time, which the module's author controls. The
> cooldown is a best-effort delay, not a guarantee: a backdated release, or a new tag placed on an
> old commit, is not held, and a date in the future holds the version until the window after that
> date passes.

Set `freshness.enabled` to `false` to send no extra requests. See
[Configuration](../configuration.md) for the cooldown window.

## `replace` Directives to a Filesystem Path

A filesystem `replace` with a version on the left (`replace acme.com/mod v1.2.0 => ./local/mod`)
applies to that version only, under the [precedence rules](#replace-and-exclude-which-version-is-checked)
above. A `require` of any other version is checked as usual.

A module `replace`d to a local filesystem path (`replace acme.com/mod => ./local/mod`) is
classified as a non-registry dependency rather than defaulting to `proxy.golang.org` — the
classification applies to the module's `require` entry too, not only the `replace` line
itself, so the same module is not fetched under its original `require`d version while its
replacement is correctly skipped. A dependency resolved this way is never sent to the
proxy, drops its pkg.go.dev hover link, and is excluded from OSV vulnerability scanning
against the public module path (resolves #1202). A `replace` to another module is different:
its [target is looked up and checked](#replace-and-exclude-which-version-is-checked), through the
`GOPROXY`/`GOPRIVATE` settings that apply to the target's own path.

**Known limitation**: two `replace` directives for the same module path and version (a malformed
or mid-edit `go.mod`) collapse to whichever is parsed last, with no diagnostic.

## GOPROXY/GOPRIVATE Support

A Go module dependency whose applicable proxy is overridden via `GOPROXY`, or
whose module path matches a `GOPRIVATE` or `GONOPROXY` glob pattern, set in the
process environment or in `$GOENV`, gets the same hover/diagnostic/completion value a
`proxy.golang.org`-resolved dependency gets — instead of showing no version
data, or (before this feature) silently checking the wrong (public) proxy.

**Precedence**: each setting (`GOPROXY`, `GOPRIVATE`, `GONOPROXY`, `GOSUMDB`,
`GONOSUMDB`) is taken from the process environment when that variable is set and
non-empty, otherwise from `$GOENV`, as `go env` does. An empty variable falls through to
the file; a whitespace-only `GOPROXY` is not empty and fails closed. `GOENV=off` disables
the file only, process variables still apply. The process environment is read once at
startup, so a variable exported later needs a restart of the server. `GONOPROXY` defaults to
`GOPRIVATE` (the first non-empty of env `GONOPROXY`, file `GONOPROXY`, env `GOPRIVATE`,
file `GOPRIVATE`), so a `GONOPROXY` in the file beats a `GOPRIVATE` in the environment.

**`go.env` defaults**: below `$GOENV`, `deps-go` reads the toolchain's own `$GOROOT/go.env` as the
lowest-precedence layer, so the order per setting is process environment, then `$GOENV`, then
`go.env`. `GOROOT` comes from the process environment, otherwise from the `go` binary found on
`PATH` (an absolute `PATH` entry, symlinks resolved, with a `bin/go` layout); `go` is never run. A
customised `go.env` such as `GOPROXY=direct` therefore changes routing, while the stock
`GOPROXY=https://proxy.golang.org,direct` is ignored as equal to the default. `GOPROXY` hops from a
`go.env` found through `PATH` are validated under the workspace registry policy; one from the `GOROOT`
environment variable is operator-trusted. GUI-launched editors on macOS often lack the Go `bin`
directory on `PATH`, in which case this layer is silently absent.

A `go.env` found through `PATH` is not trusted for its other keys either, because a directory
on `PATH` can be repository-controlled. Its `GOSUMDB` is ignored, and the effective `GOPRIVATE`,
`GONOPROXY` and `GONOSUMDB` lists are built from the process environment, `$GOENV` and a
`GOROOT`-variable `go.env` only. The patterns of a `PATH`-derived file can only mark a matching
module as unverified: its registry is not verified as a public mirror, no request is made for it,
and its vulnerability data is not checked. Such
patterns never hide a module that a trusted list already matches. Its `GOPROXY` keywords `direct`
and `off` are still honoured, because distribution `go.env` files ship `GOPROXY=direct`. With
those keywords version lookups stop, so the `yanked` and `unsatisfiable` checks go quiet; OSV
vulnerability scanning keeps working.

**Resolution**: `$GOENV` is read once per process — the `GOENV` environment
variable if it is an absolute path, else the platform default
`os.UserConfigDir()/go/env` (`~/.config/go/env` on Linux/macOS,
`%AppData%\go\env` on Windows), matching `go env -w`'s own file. `GOENV=off` disables the
file, as it does for `go` itself, and an empty `GOENV` is unset (the default file is read), while a relative `GOENV` is ignored without
falling back to the default (a relative path would resolve against a directory a repository can
influence). `GOPROXY` is
parsed as a comma-or-pipe-separated ordered chain of hops (`go help goproxy`
semantics), recognizing the `direct` and `off` sentinels; when absent, the
existing hardcoded `https://proxy.golang.org` default applies unchanged.
`GOPRIVATE` and `GONOPROXY` are comma-separated lists of `path.Match`-style glob
patterns (`go help goprivate`) matched against a module's full path — a module matching
the effective `GONOPROXY` bypasses the entire `GOPROXY` chain and routes straight to the
`direct` terminal hop, regardless of what `GOPROXY` is configured to.

A module that matches `GOPRIVATE` or `GONOSUMDB` while `GOPROXY` is unset is bypassed as
well, even when `GONOPROXY=none` excludes it: Go would ask `proxy.golang.org` for it, this
server deliberately does not, so a private path is never sent to a public service. With
`GOPROXY` set explicitly (even to `https://proxy.golang.org,direct`) and `GONOPROXY=none`,
the module is fetched through that chain, which counts as operator consent.

**Bypassed modules**: a module that is bypassed (matched by `GOPRIVATE`, `GONOPROXY` or
`GONOSUMDB`) or that has no proxy to ask (`GOPROXY=direct` or `GOPROXY=off`) is never looked
up. The server logs `fetch skipped: not looked up` at debug level instead of a Go-proxy 404
warning, and shows no "Unknown package" diagnostic for it.

**Vulnerability and supply-chain signals**: modules fetched through a `GOPROXY` chain keep
OSV and deps.dev coverage when their content is verified by the public checksum
database: `GOSUMDB` unset or `sum.golang.org`/`sum.golang.google.cn` (with an optional
`+key` and sumdb-proxy URL), and the module matches neither `GONOSUMDB` nor `GOPRIVATE`.
`GOSUMDB=off` or a custom checksum database, combined with a `GOPROXY`, turns these
signals off for the chain's modules, because a private checksum database proves nothing
about public content. A chain made only of `off`/`direct` is treated the same way: the go
command still verifies origin fetches against the checksum database, so those modules are
scanned unless `GOSUMDB=off`, `GONOSUMDB` or `GOPRIVATE` excludes them. A module matching
only `GONOSUMDB`, while every `GOPROXY` hop was rejected, is treated as an unverified mirror:
nothing is scanned, hover says so and the CLI counts it as not checked.
A private module (excluded by `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB` or `GOSUMDB=off`) is not
scanned: hover says so and
[`--fail-on unchecked`](../cli.md#failing-on-unchecked-vulnerability-coverage) fails on it.

**Disclosure**: with `GOPROXY` set to a chain with a URL, `direct` or `off` hop (from the process
environment or from `go env -w`), the names of modules not matched by `GOPRIVATE` or
`GONOSUMDB` are sent to OSV.dev (on by default) and, on hover, to deps.dev, exactly as for a
user without `GOPROXY`. With `GOPROXY=off`, a private module not listed in `GOPRIVATE` or
`GONOSUMDB` goes to OSV.dev as well, the same as with no `GOPROXY`. Set `GOPRIVATE` or `GONOSUMDB`
for private module paths, or turn the OSV and `supply_chain` features off. Users who only had `go env -w GOPROXY=...` and no
`GOPRIVATE` previously sent nothing for such modules; that changed with process-environment
support, intentionally, for parity with users without `GOPROXY`.

**Empty and whitespace values**: as in Go, a whitespace-only list variable (for example
`GOPRIVATE=" "`) is set, matches nothing, and shadows the `$GOENV` list. With `GOPROXY`
unset, private modules are then treated as public. An explicit
`GOPROXY=https://proxy.golang.org,direct` plus a `GONOSUMDB`-only module sends that module
to `proxy.golang.org`, while an unset `GOPROXY` bypasses it.

**Version lists**: each proxy hop is asked for `/@v/list`, as the go command does, so older pins,
"Newer version available" and the recent-versions list work as they do without a `GOPROXY`. A hop that
answers `404`/`410` (or an empty list) for `/@v/list` falls back to `/@latest`; that one-entry list is
too incomplete to call a pin unsatisfiable, so no `unsatisfiable-requirement` warning is raised for it.

**`direct`/`off` show no data (phase 1 limitation)**: `deps-go` has no
direct-VCS resolution mechanism (no `go-import` meta-tag discovery, no
arbitrary-VCS client), so both the `direct` sentinel and `off` are
implemented as fail-closed terminal hops — the chain-fallback mechanics are
correct (a proxy hop's explicit not-found response falls through to the
next hop, including `direct`/`off`), but neither sentinel itself produces
version data. This preserves `GOPRIVATE`'s confidentiality guarantee (a
private module path is never sent to any proxy hop) even though no
replacement data is shown yet.

**Authentication**: phase 1 carries **no** authentication at all — the same
Cargo/npm/PyPI precedent. A `GOPROXY` hop URL with embedded userinfo
(`https://user:pass@…`) is rejected outright rather than stripped-and-used;
`.netrc` and a bare local-filesystem-path hop are not detected or
acknowledged.

**Fail-closed on misconfiguration**: a `GOPROXY` hop that fails validation
(not `https`, malformed, or blocked by the reachability policy below) is
dropped from the chain (with a logged warning) when other valid hops
remain; if every hop turns out invalid, the whole chain fails closed
(no version data for any affected dependency) — never a silent fallback to
`proxy.golang.org`. A transport failure (timeout, 5xx, connection refused)
on any hop halts resolution for that dependency rather than silently
falling through to the next hop, mirroring [PyPI](pypi.md#customprivate-indexes)'s
identical trade-off for the same reason: falling through would risk resolving a
private module through a fallback the reachability state does not actually
support.

**`,` vs `|` separator semantics**: the two `GOPROXY` separators are not
interchangeable — each governs a different fallback trigger for the hop
transition it precedes, matching `go help goproxy`/`modfetch/proxy.go`:
- `,` falls through to the next hop **only on an explicit not-found
  response** (`404`/`410`) — a transport failure (timeout, 5xx, connection
  refused) on that hop halts resolution for the dependency instead (see
  above).
- `|` falls through to the next hop on **any** error from that hop,
  including a transport failure.

A single `GOPROXY` value may mix both (e.g.
`GOPROXY=https://a.example|https://b.example,direct`); each transition
between two consecutive, *valid* hops keeps the separator that preceded
it, so a chain can combine "skip on any failure" and "skip only when
genuinely absent" hop-to-hop as needed.

When an invalid hop is dropped (per the fail-closed rule above) between
two surviving hops, the separators on either side of the dropped entry
are merged, with the more permissive one (`|`) winning: for example,
`GOPROXY=https://a.example|not-a-valid-url,https://c.example` records `|`
for the `a` -> `c` fallback, not the `,` that happened to follow the
dropped entry — a "skip on any failure" the user wrote is never silently
narrowed to "skip only when not found" just because the hop in between
turned out invalid.

**Proxies.** The `GOPROXY` chain comes from your `$GOENV` or process environment, which you own, so it is an
[operator-owned registry](../configuration.md#operator-owned-registries): it follows your system
proxy like the public registries. Workspace-guarded traffic stays direct by default (see
[Proxies and guarded registry traffic](../configuration.md#proxies-and-guarded-registry-traffic)).

**Reachability policy**: every `GOPROXY` hop comes from your `$GOENV` or process environment, so it is trusted and
**ignores `registries.workspace_registries`, including `"off"`**, and may resolve to a private
address under `"public_only"` (see [Operator-owned registries](../configuration.md#operator-owned-registries)).
A hop whose host is never a registry (loopback, link-local, cloud-metadata, unspecified,
reserved) is still refused under every setting, by the shared
[connect-time message](cargo.md#customprivate-registries). A hop blocked this way halts a `,`
chain with that message; in a `|` chain a later not-found or error does not hide it. The default
public chain (`https://proxy.golang.org,direct`) used when neither declares a
`GOPROXY` override is never subject to this gate — it is the same
ungated public-tier client `deps-go` already uses today. A hop blocked by the
policy surfaces the same informational diagnostic every other ecosystem's
blocked registry does (issue #958), naming the blocked host class independently
of any other invalid hop earlier in the chain — one diagnostic per document,
since `GOPROXY` is a single config-global declaration rather than a
per-dependency one.

**Known limitations**:
- Editing `$GOENV` does not take effect until the affected `go.mod` is next
  reparsed (edited, or the document reopened) — there is no dedicated file
  watcher for it yet.
- `GOFLAGS` is not read.
- A `GOPROXY` with embedded userinfo fails closed for every module, whether it comes from
  the process environment or from `$GOENV`.
- Checksum-database verification itself is out of scope — no ecosystem crate in this
  project performs integrity verification; `GOSUMDB`/`GONOSUMDB` only decide whether a
  proxied module counts as public content for OSV and deps.dev.
- Package-*name* completion is unconditionally a no-op for a dependency
  resolved to a non-default `GOPROXY` chain or a `GOPRIVATE`-routed
  module — Go has no package-name search endpoint in its module-proxy
  protocol at all.
