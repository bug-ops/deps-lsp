# Conventions

## Inlay Hint Icons at a Glance

Every ecosystem's "inlay hints" (the inline text shown right next to a dependency's
version in the manifest) come from the same small set of icons, all defined in `deps-core`'s
`Ecosystem` trait defaults and `deps-lsp`'s config:

| Icon | Meaning | Shown when |
|------|---------|------------|
| ✅ | Up to date | The declared version already matches the latest available version. |
| ❌ `<version>` | Update available | A newer version exists; `<version>` is the latest one, substituted into the hint text. |
| ⏳ | Loading | Version/vulnerability data is still being fetched from the registry. Only appears for editors that don't support LSP work-done progress reporting — most editors show a native progress indicator instead. |
| ⚠ `<version>` | Lookup failed | The registry lookup failed or returned 404, so the latest version is unknown; `<version>` is the in-use version. |
| ℹ `<version>` | Not looked up | The dependency's registry was not queried (a bypassed or unroutable source, or a custom registry the server cannot resolve). Shown for custom-registry dependencies only when up-to-date hints are enabled. |
| 📴 | Offline | Network access is disabled, so version and vulnerability data were not checked. Also appears as an "Offline: version and vulnerability data not checked" note in hover text. |

The up-to-date, needs-update and loading icons are user-configurable — an editor/client can override the up-to-date and
needs-update text via the `inlay_hints` LSP config block, and the loading text via
`loading_indicator`. The examples above are the defaults.

**Refresh after a failure.** When a registry fetch fails, the server sends
`workspace/inlayHint/refresh` so the `⚠` marker appears without an edit. Clients that do not declare
`workspace.inlayHint.refreshSupport` show failure markers only after the next edit or a manual refresh.

**✅/❌ compares against the lock file, not the manifest range, when a lock file
exists.** When a lock file (`Cargo.lock`, `package-lock.json`, etc.) is present, the
icon is decided by comparing the **lock-resolved version** against the latest
release — the manifest's version range is not consulted in that case. So a manifest
range that already covers the latest release (e.g. `Cargo.toml` declares `^2.0` and
the latest published version is `2.1.1`) can still show `❌` if the lock file hasn't
been regenerated and still resolves to an older version (e.g. `2.0.5`). The fix is to
update/regenerate the lock file, not necessarily the manifest range. The manifest
range is used directly only as a fallback, when no resolved lock version is
available. **Go is the exception**: it reads the resolved version from `go.mod`'s own
directive rather than from `go.sum`, because `go.sum` isn't a reliable source for the
in-use version — so for Go, the manifest drives the icon directly.

**Not every status gets an icon.** Yanked, deprecated, and unsatisfiable-requirement
dependencies, and OSV vulnerabilities, are surfaced as plain text in hover content (e.g.
`(yanked)`, `(deprecated)`, a CVE severity label) and as standard LSP diagnostics — the
squiggly underlines and problem-panel entries your editor already renders for warnings and
hints — rather than as an inlay-hint icon. If you don't see an icon for one of these, check
hover and the diagnostics panel instead.

## Completion While You Type

Completion items are computed for your current text, never for an older one. If your latest edit
is still being processed, the server waits up to 200 ms for it. If the edit is not ready by then,
or the file changes while the items are being built, it returns an empty list marked incomplete,
so your editor asks again as you keep typing.

## Package-Name Completion

While you type a new dependency name, the server searches the public registry only when your project
and your settings leave that name there. You get no suggestions when:

- the typed text starts the name of a dependency the manifest takes from somewhere else, such as a
  path, a git repository or a private registry;
- a registry, mirror or routing setting sends the typed name, or a name in the manifest that starts
  with it, somewhere else;
- more than 256 names in the manifest start with the typed text;
- the document is not a local file.

A manifest is often unreadable while you type into it. The server then judges by the last version
that parsed, and offers nothing if that one cannot answer for your current text.

No suggestions therefore does not mean that no such package exists. Type the full name instead.

## Hover, Diagnostic & Code Lens Text Conventions

Hover content is Markdown, built from the same handful of building blocks across
every ecosystem; diagnostics and code lens titles are plain text with no icon or
Markdown convention of their own.

| Convention | Example | Meaning |
|------|---------|------------|
| `**Label**: \`value\`` | `**Current**: \`1.2.0\``, `**Latest**: \`1.3.0\`` | Bold label plus a code span for a version/fact. The package name itself is an H1 heading, linked to the registry page when one is available. |
| `*(status)*` | `` `1.2.0` *(yanked)* `` | Yanked/deprecated status, always italicized in parentheses, shown next to the version in the "Recent versions" list. Most ecosystems say `*(deprecated)*`; Composer uses Packagist's own term, `*(abandoned)*`. |
| `> callout` | `> ⏳ **Recently published** — ...` | Markdown blockquote shown when a version is still inside the release-cooldown window. |
| `### Security advisories` | `- **[CVE-XXXX-YYYY](advisory link)** — critical` then a summary line and `Fixed in: \`1.2.4\`` | One bullet per advisory: linked CVE/GHSA id, plain-text severity (`critical`/`high`/`medium`/`low`/`unknown severity`/`confirmed malicious package`/`maintenance-status notice, not a vulnerability`), a summary line, and the fixed-in version. When a package has been scanned and has no advisories, hover shows `**No known vulnerabilities** (OSV.dev)` instead — this line only appears after a scan actually ran, never for an unscanned package. |
| unheaded line | `🔐 **Supply chain**: OpenSSF Scorecard \`7.5\`/10 · Provenance: verified` | OpenSSF Scorecard score and/or SLSA-provenance verdict (via deps.dev), on its own line with no heading. Omitted entirely when neither signal is available. |
| `---` + footer | `⌨️ **Press \`Cmd+.\` to update version**`, `📴 *Offline: version and vulnerability data not checked*` | Each footer is preceded by a Markdown horizontal rule. The first appears when a newer version is available and the dependency's requirement isn't an unresolved template placeholder (`codeAction` would return zero actions for one, so the footer stays suppressed); the second while `network.offline` is active. |
| `---` + footer | `*Vulnerability data was not checked: no resolved or exact version was available to query*` | Shown per dependency, while online, whenever the OSV scan was skipped for that dependency instead of run — same purpose as the offline footer above but for a per-dependency reason (no resolvable version, a resolved tag that is not a full version, an OSV.dev query failure, a truncated result set, a package name or ecosystem OSV.dev doesn't support). Never appears together with the offline footer, and never for a dependency that OSV.dev genuinely scanned. |

A dependency skipped for one of these reasons also gets a single, file-level
Information diagnostic aggregating every skipped dependency in the document (one
`RelatedInformation` entry per dependency, capped at 9 plus an "N more" tail), so the
signal is visible in the Problems panel too, not just on hover. Dependencies skipped
because the package name or ecosystem itself cannot be mapped to OSV.dev (e.g. a
`jsr:`-pinned Deno dependency) are excluded from this diagnostic — that state is
permanent for as long as the dependency is declared that way, so a standing
Problems-panel entry would be unactionable noise — but still show the per-dependency
hover footer above.

**Diagnostics and code lens are plain text, not Markdown, and have no icon
convention.** Diagnostic message wording is deliberately not unified across rule
types even for similar situations (for example, "yanked and currently in use" and
"yanked but only reachable through the declared range" use different phrasing) —
their visual severity (squiggly underline color, problem-panel icon) comes
entirely from the editor, driven by the `diagnostics` config block (HINT/WARNING
per rule), not from any icon deps-lsp draws itself. Code lens
titles follow the same plain-text rule: "Update 1 outdated dependency" / "Update
{n} outdated dependencies", and for GitHub Actions/GitLab CI, "Pin 1 {kind} to
commit SHA" / "Pin {n} {kind} to commit SHA" — no emoji, positioned on the
manifest's first line.
