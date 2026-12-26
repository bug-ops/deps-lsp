# deps.dev GOSSIP Signals (issue #1456)

Sources hover's and diagnostics' outdated-release-cooldown callout from deps.dev's
authoritative GOSSIP (Google Open Source Security Intelligence Platform) Dynamic Cooldown
signal, and adds a live hover low-usage/slopsquatting-risk callout — on top of, never
replacing, the existing local cooldown heuristic.

## How It Works

For a declared dependency in one of the eight [deps.dev](https://deps.dev)-covered
ecosystems (Cargo, npm, PyPI, Go, Bundler, Maven, Gradle, NuGet), `deps-lsp` asks deps.dev
about exact versions through the v3alpha `findingsbatch` endpoint. A finding belongs to the
version it was asked for. A version with no finding of its own is judged by the local
heuristic (`freshness.cooldown_secs`).

- **Settling**: after it fetches a document's versions, `deps-lsp` asks about each
  dependency's latest version. While a release is held, it also asks about the version it
  would name instead and the ones after it. It settles again when the file or its lock file
  changes, when you enable GOSSIP, or when you change the `freshness` settings. One package
  gets at most four batches (141 versions in total). For a version left without an answer
  (batches used up, a failed request, or the fetch timeout), the local release-age window
  decides. While `freshness.enabled` is
  `false`, settling asks nothing.
- **Cooldown**: hover's "Latest" callout and the outdated-dependency diagnostic use the
  findings the document already holds. A GOSSIP-sourced cooldown callout is worded
  distinctly ("deps.dev/GOSSIP reports..."), so you can tell it apart from the local
  heuristic.
- **Update actions**: hover and code actions also ask about the versions an update can
  write, and wait briefly for the answer. A version not answered in time is left out of the
  update count in hover, and a late answer serves the next request. "Update all" asks about
  the versions it is about to write before it plans the edits.
- **Low usage**: hover looks up the pinned or resolved version and flags one that deps.dev
  considers suspiciously low-usage, a slopsquatting risk signal, as a low-severity invitation
  to double-check the package name. The lookup is skipped when no concrete in-use version
  can be resolved (a range requirement with no lock file).
- **Completion** gets its own, GOSSIP-free local cooldown baseline: every version
  candidate's relative-age label is badged (⏳) when it falls within the configured
  cooldown window, using the same locally-known publish timestamps completion already
  collects. This works for all 15 ecosystems, including the seven GOSSIP doesn't cover, and
  needs no network call.

Composer, GitHub Actions, GitLab CI/CD, pre-commit, Dart, Swift, and Deno have no
[deps.dev](https://deps.dev) coverage — completion's local baseline still covers them,
hover/diagnostics fall back to the local heuristic exactly as they did before this feature.

## Waiting Time

With GOSSIP enabled, diagnostics for a document whose versions have no remembered answer can
arrive later, by at most the fetch timeout (`cache.fetch_timeout_secs`, capped at 30 seconds).
Inlay hints are refreshed before that wait. "Update all" can wait the same time before it
applies edits. With GOSSIP disabled, nothing waits on deps.dev.

## What Is Sent to deps.dev

With GOSSIP enabled, dependency names **and version numbers** are sent: latest and candidate versions, the versions
an update action or "Update all" can write, and the in-use version hover checks for low usage.
A name that any declaration in the document resolves from a private source is not sent, and
nothing is sent in offline mode.

## Configuration

Ships **disabled by default** — enable via `gossip.enabled` (see the
[Configuration reference](../configuration.md#configuration-reference)). Opt-in for the
same reason the [typosquat diagnostic](typosquat-detection.md) is: it discloses your
dependencies to deps.dev (see [What Is Sent to deps.dev](#what-is-sent-to-depsdev)). Completion's local
cooldown baseline is unaffected by this flag — it never reads GOSSIP data and is always on
(subject to the existing `freshness.enabled`/`freshness.cooldown_secs` settings).

## `deps-cli` Parity (issue #1474)

`deps-cli check`/`update` also honor `[gossip].enabled` (spec 074). Unlike `deps-lsp`'s
integration above (where a finding counts as a
[release-age hold](version-diagnostics.md#release-age-holds)), in `deps-cli`
GOSSIP is also the only mechanism that changes which version counts as
"latest" itself, for both `check`'s `Outdated` classification (indirect only — no new
`Category`/`--fail-on` token) and `update`'s fix-target selection, since both share one
classification pipeline.

This is **floor-protected**, and requires a concretely resolved in-use version to do
anything at all: GOSSIP may only exclude a version strictly newer than the dependency's
already-declared/in-use version, and only when one can actually be resolved (lockfile-backed,
or an unambiguous exact pin). The floor is a hard lower bound not just on what GOSSIP may
exclude but on the *final* pick itself — even when the floor version survives filtering, it
can still turn out to be unselectable by the ecosystem's own rules (e.g. an in-use prerelease
or yanked version); if that happens, `deps-cli` falls back to the pre-GOSSIP pick rather than
ever accepting an even-older release below the floor. So `latest` can never regress below
what's already declared — a manifest already pinned to the flagged version is left untouched,
GOSSIP can never point `update` at a downgrade, and an `Outdated` finding is attributed to
GOSSIP in its message only when the exclusion actually changed the pick. When no in-use
version can be resolved at all (a fresh dependency add, or any range requirement with no
lock file — the common case for a bare Cargo requirement, which is a range, not an exact pin,
or an unlocked npm/PyPI range), GOSSIP deliberately excludes nothing for that dependency this
run, rather than risk a downgrade with no floor to protect it.

`update --security-only`'s fix target comes from the advisory instead, so GOSSIP (like the
local cooldown heuristic) has no effect there — `deps-cli` warns about this the same way it
already does for `--cooldown`.

A `[gossip]`/`[typosquat]` section that differs from the default now prints a
"has no effect" warning for an *auto-discovered* `deps.toml`
(`[gossip]` — reset back to default there, spec 062's untrusted-input hardening) or,
for `[typosquat]` specifically (`deps-cli` has no typosquat integration at all yet), for an
*explicit* `--config` file too.

## Known Limitations

- An answer is reused for up to an hour, and a failed request is not retried for 90 seconds.
  An idle document keeps the findings it has until it is settled again (an edit, a reopen, or
  a configuration change).
- `deps-cli` has no Low-Usage Packages parity — no existing user demand signal for the CLI's
  equivalent of hover's "invite to double-check" callout (deferred, spec 074 §1).
- The GOSSIP API is still `v3alpha` (no GA designation) — same provisional-integration
  posture as the typosquat diagnostic.
