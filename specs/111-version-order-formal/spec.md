---
aliases: [Version ordering formal specification]
tags:
  - sdd
  - spec
  - formal
created: 2026-12-24
status: approved
related:
  - "[[MOC-specs]]"
  - "[[constitution]]"
---

# Feature: Formal specification of version ordering and range satisfaction

Issue #2642, the remainder of Phase 1 of #2612. Phase 2 (further ecosystems) is out of scope.

## 1. Overview

A Lean 4 model in `formal/` of the version orders and requirement matching of Maven, NuGet and
RubyGems, of `TagOrder`, and of `latest_satisfying`. The model is compared with the Rust code by
differential tests (L0); the requirements below are stated in Lean (L1) and, after a human
approves the statements, proved (L2). No comparator or matcher result changes.

**Out of scope**: parsers, registry clients, caching, OSV, LSP plumbing; lenient tag parsing;
placeholder detection; the pre-release policy (`PrereleasePolicy::for_dependency`).

## 2. User story

AS A maintainer I WANT the ordering and matching rules proved against a model that the code is
tested against SO THAT "outdated", "latest" and update suggestions are not wrong in the ways
listed in #2612.

## 3. Requirements

Five formal requirements exceed the usual limit of three: #2612 names all five, each is a pure
function with a crisp statement and past defects, VORD-003 to VORD-005 rest on VORD-001, and
VORD-004 is proved once over a generic structure.

"Recognised" means the ecosystem formatter's `recognise_requirement` accepts the text, and
"bounded" means it is at most `MAX_REQUIREMENT_LEN` (256) bytes.

### VORD-001

**Priority**: must
**Formal**: invariant
**Formal target**: L2

THE SYSTEM SHALL order versions by a total preorder (reflexive, antisymmetric under swapping,
transitive): Maven `compare_versions`, NuGet `compare_versions` and RubyGems `compare_versions`
on all strings, and `TagOrder` on versions.

`TagOrder` is reached through `compare_tags` with strict `vX.Y.Z[-pre]` tags.

### VORD-002

**Priority**: must
**Formal**: algorithm
**Formal target**: L2

THE SYSTEM SHALL compare Maven range bounds with the range comparator, which equals the total
order applied after dropping the zero segments one version has beyond the other.
WHEN the two orders differ THE SYSTEM SHALL answer `None` from `try_compare_versions`.

The range comparator is reflexive and antisymmetric but not transitive. Range membership uses
it, never the total order.

### VORD-003

**Priority**: must
**Formal**: algorithm
**Formal target**: L2

WHEN a requirement is recognised and bounded THE SYSTEM SHALL answer `satisfies`,
`compile_requirement`, `requirement_already_resolves_to` and `is_requirement_up_to_date`
according to one denotation per ecosystem:

| Requirement | `satisfies` | matcher | already resolves | up to date |
|---|---|---|---|---|
| Maven range | in the union | in the union | in the union | `latest` in the union |
| Maven bare version | literal match | range comparator equal; anything for a snapshot pin | as matcher | literal match |
| NuGet float | in the float set | in the float set | in the float set | `latest` in the float set |
| NuGet floor, pin, interval | in the range | in the range | inclusive lower bound equals | floor: `latest` not above it; else `latest` in the range |
| RubyGems list | all constraints | all constraints | all constraints | `latest` meets all |

The same requirement ties `satisfies` to the text as each ecosystem documents it, without the
model's requirement parser, for recognised and bounded text of these forms: Maven and NuGet
`[a]`, `[a,)`, `(a,)`, `(,b]`, `(,b)` and the four two-sided brackets; Maven unions
`(,a],[b,)`; NuGet bare `a`, `M.*` and `M*`; RubyGems `=`, `!=`, `>`, `<`, `>=`, `<=`, a bare
version, `>= a, < b`, and `~>` with one to three numeric segments.

THE SYSTEM SHALL report a version as explicitly excluded by a RubyGems requirement exactly when
a `!=` constraint names it.

### VORD-004

**Priority**: must
**Formal**: algorithm
**Formal target**: L2

Premises: `available` is sorted newest first by the ecosystem order. The scanned part starts at
`latest`, or at the top when the requirement floats over pre-releases, only admits versions
ahead of `latest`, or `latest` is not listed. A version is *admissible* when it is matched, not
blocking-yanked and allowed by the pre-release policy (a parameter).

- WHEN `latest_satisfying` answers `Listed(v)` for an untagged requirement THE SYSTEM SHALL have
  picked an admissible scanned version that no admissible scanned version exceeds.
- THE SYSTEM SHALL answer `NoneListed` exactly when no scanned version is admissible.
- WHEN the requirement is the `latest` tag THE SYSTEM SHALL answer `Listed(latest)`; another
  tag, or an unjudgeable requirement, gives `Unmodellable`.
- WHEN the in-use version is admissible and scanned THE SYSTEM SHALL answer a version not below
  it.
- WHEN a NuGet floor is reported as not up to date THE SYSTEM SHALL have a floor below `latest`.

### VORD-005

**Priority**: must
**Formal**: algorithm
**Formal target**: L2

THE SYSTEM SHALL resolve a NuGet floating version to a highest version among those matching it,
and to nothing exactly when none matches or the text does not float.

The user approved the statements on 2026-12-24 (digest `4d2c367d`,
`formal/events/`); they are proved.

## 4. What the statements do not guarantee

> [!warning] Show this section to the user with the statements
> All statements are about the Lean model. The link to the Rust code is a differential test on
> random inputs, not a proof.

### 4.1 Where the code makes a claim of #2612 false or out of reach

| #2612 says | Stated here | Why |
|---|---|---|
| O3: the denotation is "defined from the ecosystem's documentation" | only for the text forms listed under VORD-003; for every other recognised text the four functions are stated against the model's own requirement parser | if the code misread such a form and the model copied it, every theorem would still hold. The comparators and version parsers are tied to no documentation at all: "below" and "equal" in the documented forms mean what the modelled comparator says |
| O3: a union of intervals over `compare_E` | Maven intervals use the range comparator; RubyGems `~>` bounds the release of `v` | neither is an interval of the total order |
| O3: one denotation for all four functions | per-function table (VORD-003) | Maven bare versions are literal in two functions and comparator-equal in two; NuGet "already resolves" and "up to date" ask other questions |
| O3: `satisfies v r` for every `r` | recognised and bounded (at most 256 bytes) requirements only | other text is not covered; some of it is still matched (#2656) |
| O4: `some v` ⇒ no other satisfying candidate is greater | only among the scanned versions | a version above `latest` is deliberately not picked unless the requirement floats or admits only versions ahead |
| O4: `none` ⇔ no candidate | `NoneListed` ⇔ none in the scanned part; `Unmodellable` is separate | the function has a third answer, and `latest` tags answer without a scan |
| O4 `no_downgrade`: a suggested update is never below the resolved version | only for `latest_satisfying`, and only when the in-use version is admissible and scanned | its production callers report a value. No statement covers the edits `update` or the editor write. For NuGet floors one statement helps; for Maven and RubyGems nothing does: a requirement `2.0` against latest `1.9` is "not up to date" |
| O4 holds for any candidate list | premise: `available` is sorted newest first | the three registry clients sort with the modelled order, but nothing here proves it. The Maven client (also Gradle's) then breaks the premise: `move_release_to_front` moves `<release>`, or without one the first stable entry, ahead of newer entries. On such a list `latest_satisfying` answers the first admissible entry in list order, so a newer admissible version can be passed over, even one in use (#2706) |
| O2: the orders agree exactly where `try_compare_versions` is `Some` | true by definition, plus the excess-zero characterisation | — |

### 4.2 Modelling choices

| Choice | Effect |
|---|---|
| `PrereleasePolicy::for_dependency` is not modelled | the pre-release policy is a parameter of VORD-004 |
| Lenient tag parsing is not modelled | O1 for `TagOrder` holds for parsed versions; strict tags only reach it through the oracle |
| NuGet lowercasing is ASCII in the oracle | `str::to_lowercase` differs on non-ASCII letters, in pre-release identifiers and float labels; O1 is stated for any lowercasing |
| NuGet `satisfies` is the formatter's `version_satisfies_requirement` | #2612 names `version::satisfies`, which does not treat floats; the model covers the function that does |
| Placeholder detection is not modelled | every recognised requirement is built from version tokens, operators and brackets, so none holds a placeholder |
| `M*` (NuGet) follows NuGet.Client, not the documentation page | the page does not define it |
| NuGet `(a)`, documented as invalid, has no statement | it is never recognised, so no test could link a claim about it to the code |
| Maven's `explicitly_excludes` (a gap in a union) is not modelled | #2612 names only the RubyGems function |

## 5. Acceptance criteria

```
GIVEN the Lean package
WHEN check-gate.sh runs at L1 before approval (with --allow-unapproved)
THEN every statement type-checks against its theorem and every witness is proved
```

```
GIVEN the oracle executable
WHEN the differential tests run with at least 5000 cases per op
THEN model and code agree
```

```
GIVEN approved statements
WHEN the gate runs at L2
THEN no theorem depends on sorry or on an axiom outside propext, Classical.choice, Quot.sound
```

## 6. Edge cases

| Case | Behaviour |
|---|---|
| Unparsable or oversized numeric segment | NuGet: counts as 0; Maven and RubyGems: arbitrary precision |
| Malformed Maven range | not recognised, outside VORD-003 |
| NuGet text with `*` that cannot float | recognised, denotes nothing, no matcher is compiled (`Unmodellable`) |
| Inverted interval | denotes nothing |

## 7. Agent boundaries

- **Always**: run the gate and the differential tests after editing `formal/`.
- **Ask first**: any change to `Deps/Model/` or `Deps/Spec/` after approval (it voids it).
- **Never**: approve statements as an agent, weaken an approved statement, add an axiom, lower
  a target, or change a comparator to make a proof close.

## 8. Success criteria

- [x] VORD-001 to VORD-005 approved by a human and proved without `sorry`.
- [x] `formal` jobs required in CI; 5000 cases per op on pull requests, 20000 nightly.
