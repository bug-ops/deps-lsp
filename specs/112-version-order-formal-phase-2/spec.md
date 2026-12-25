---
aliases: [Version ordering formal specification, Phase 2]
tags:
  - sdd
  - spec
  - formal
created: 2026-12-24
status: draft
related:
  - "[[MOC-specs]]"
  - "[[constitution]]"
  - "[[111-version-order-formal/spec]]"
---

# Feature: Formal specification of version ordering and range satisfaction, Phase 2

Issues #2670, #2671, #2672, #2673, #2674 and #2675 (Phase 2 of #2612), delivered in one pull
request. [[111-version-order-formal/spec]] is Phase 1 and stays unchanged.

## 1. Overview

The Lean 4 model in `formal/` gains the version orders and requirement matching of Composer, Go,
Gradle, Dart, Swift and PEP 440, the upper bounds that `Package.swift` forms build, and the
up-to-date heuristic the six share. The model is compared with the Rust code by differential
tests (L0); the requirements below are stated in Lean (L1) and, after a human approves the
statements, proved (L2). The formalisation itself changes no comparator or matcher result; where a
later fix did, the statements describe the fixed code.

**Out of scope**: any Rust fix; `Pep440Matcher` in `deps-core` (no production caller); the
registry clients' sorts; parsers beyond what a requirement needs; OSV; LSP plumbing.

## 2. User story

AS A maintainer I WANT the ordering and matching rules of these ecosystems proved against a model
that the code is tested against SO THAT "outdated", "latest" and update suggestions are not
wrong.

## 3. Requirements

Seven formal requirements exceed the limit of three; the user approved this (one per issue plus
`no_overflow`). Each is a set of pure functions with a known defect behind it: Composer, Go and
Swift had #2565, #2459, #2580 and #2366; Dart reported `^0.0.3` / `0.0.9` as satisfied but outdated
(#2698) and admitted `2.0.0-alpha` for `<2.0.0` (#2693); PEP 440 `==V.*` did not pad with zeros
(#2699); Gradle reuses the interval code that Maven and NuGet run.

"Recognised" means the formatter's `recognise_requirement` accepts the text, and "bounded" means
it is at most `MAX_REQUIREMENT_LEN` (256) bytes. VORD-006 to VORD-011 each also carry the four
heuristic statements of section 4.3, so that dropping one ecosystem loses none of them.

### VORD-006

**Priority**: must
**Formal**: algorithm
**Formal target**: L2

THE SYSTEM SHALL order Composer versions by a total preorder on all strings.

WHEN a Composer requirement is recognised and bounded THE SYSTEM SHALL answer as the Composer row
of section 4.1 says, and as the documentation says for the forms of section 4.4.

WHERE the requirement text has no `|`, THE SYSTEM SHALL NOT admit a version that the requirement
explicitly excludes.

WHEN a `^a.b.c` requirement carries a stability flag THE SYSTEM SHALL answer "up to date" as for the
same requirement without the flag, and the same holds for any single caret term (`^8@beta`).

WHEN a `^a.b.c` requirement has a `@flag` OR branch beside it THE SYSTEM SHALL admit every version
and answer "up to date".

### VORD-007

**Priority**: must
**Formal**: algorithm
**Formal target**: L2

THE SYSTEM SHALL order the Go versions that `try_compare_versions` parses by a total preorder,
and answer nothing for any other pair.

WHEN both versions parse strictly and neither has a pre-release THE SYSTEM SHALL give the same
answer from `compare_versions`. Elsewhere `compare_versions` is not transitive, and a statement
holds a concrete counterexample.

WHEN a Go requirement is recognised and bounded THE SYSTEM SHALL answer as the Go row of
section 4.1 says, and as the documentation says for the forms of section 4.4.

### VORD-008

**Priority**: must
**Formal**: algorithm
**Formal target**: L2

THE SYSTEM SHALL order parsed Gradle versions by a strict partial order: two of them are
unordered exactly when one is a proper numeric prefix of the other, and the order is transitive
where it is defined.

WHEN a Gradle requirement is recognised and bounded THE SYSTEM SHALL answer as the Gradle row of
section 4.1 says, and as the documentation says for the forms of section 4.4.

### VORD-009

**Priority**: must
**Formal**: algorithm
**Formal target**: L2

THE SYSTEM SHALL order Dart versions by a total preorder on all strings.

WHEN a Dart requirement is recognised and bounded THE SYSTEM SHALL answer as the Dart row of
section 4.1 says, and as the documentation says for the forms of section 4.4.

WHEN a Dart requirement is `^M.m.p` THE SYSTEM SHALL answer "up to date" with pub's next breaking
version as the bound.

### VORD-010

**Priority**: must
**Formal**: algorithm
**Formal target**: L2

THE SYSTEM SHALL order the Swift versions that `SwiftFormatter::compare_versions` parses by a
total preorder, and answer nothing for any other pair.

WHEN a Swift requirement is recognised and bounded THE SYSTEM SHALL answer as the Swift row of
section 4.1 says, and as the documentation says for the forms of section 4.4.

### VORD-011

**Priority**: must
**Formal**: algorithm
**Formal target**: L2

THE SYSTEM SHALL order parsed PEP 440 versions by a total preorder over epoch, release,
pre-release, post-release, development release and local label.

WHEN a PyPI requirement is recognised and bounded THE SYSTEM SHALL answer as the PEP 440 row of
section 4.1 says, and as the documentation says for the forms of section 4.4.

### VORD-012

**Priority**: must
**Formal**: invariant
**Formal target**: L2

The model mirrors `checked_add` with the `2^64` bound; over plain natural numbers the claim would
be empty.

WHEN `from:`, `.upToNextMajor` or `.upToNextMinor` builds an upper bound THE SYSTEM SHALL build it
only as `component + 1 < 2^64`. `..<` and `...` copy the written upper literal, and nothing is
claimed about it.

- `next_major` is nothing exactly when the major does not parse or is `2^64 - 1`.
- `next_minor` is nothing exactly when the major does not parse, the minor does not parse, or the
  minor is `2^64 - 1`. A missing minor counts as `0`, so it parses.
- WHEN the upper bound is nothing THE SYSTEM SHALL write `>=lower` with no upper bound.

## 4. What the four functions mean

The four are `satisfies`, the compiled matcher, "already resolves" and "up to date".

### 4.1 Per ecosystem

For recognised text of at most 256 bytes. "Denotation" is the `satisfies` meaning. No ecosystem
overrides "already resolves", which is `matcher = Some(true)`. "Up to date" is the shared heuristic
of section 4.3; Composer passes it the requirement with the spaces after `>`, `<` and `=` removed and
without stability flags, except the flag of a comparator.

| Ecosystem | `satisfies` | matcher |
|---|---|---|
| Composer | OR of AND of clauses | same; none for `@dev`, `dev-*`, `*-dev`, where `satisfies` may still be true (`2.0@dev` / `2.0`) |
| Go | exact, or prefix followed by `.`, `-`, `+` | none for a pseudo-version, a placeholder or non-canonical text |
| Gradle | range, `+` prefix, `!!`, `latest.*`, exact; a `-SNAPSHOT` pin is satisfied by every version | separate branch order; none for a union, which satisfies nothing |
| Dart | AND of clauses split at all whitespace, after the whitespace following `<`, `>`, `=` and `^` is removed; `<V` rejects a pre-release of `V` unless a clause other than `<` and `<=` (`>=`, `>`, `^` or an exact version) has a pre-release of the same release | same |
| Swift | `VersionReq` with pre-release exclusion, at most 32 comparators | same; none if either side does not parse. A `v`-prefixed candidate satisfies nothing, although the order accepts it |
| PEP 440 | OR of specifier sets, including Poetry shapes | same; none for placeholders and local-version requirements |

PEP 440 `==V.*` is a prefix match after the candidate's release is padded with zeros to the length
of `V`, with equal epochs; `!=V.*` is its negation.

Composer bounds: a stability flag other than `@stable` on the operand of `>=`, `>`, `<=`, `<`, `!=`
or `<>` qualifies a version with no suffix or a `stable` one (`<2.0@beta` compares with `2.0-beta`);
`=` and `==` ignore it. A `patch`, `pl` or `p` suffix sorts above the release, so `1.0.0` does not
admit `1.0.0-patch`. `^`, `~` and wildcard ranges admit only a candidate that starts with a digit
after its `v`, so not `dev-master`.

Composer exclusion: with `|` in the text, a `!=` in any branch excludes, even if another branch
admits. A version can also be excluded without any `!=`: `<1.0 || >=2.0` explicitly excludes `1.5`,
which lies in the gap between the branches.

### 4.2 `latest_satisfying` (O4)

The four `latest_satisfying` statements of Phase 1 hold for every version type and order, so no
new statement is needed. Their premises are a total preorder `cmp` and a list sorted newest
first. The version type is always one of version strings (the subtype that parses, where the
order is partial), because `latest` is found by string equality.

| Ecosystem | `cmp` | Is `available` newest first in Rust? |
|---|---|---|
| Composer | `compare_versions` after stripping a leading `v`, as `walk_requirement` compares | operator indexes are sorted by the normalised version; for Packagist the server's order is trusted |
| Go | the strict order | **no**: its own sort key with a fallback for non-canonical entries; not guaranteed |
| Gradle | Maven `compare_versions` (Gradle's own comparator is partial) | **not always**: the Maven registry moves `<release>` ahead of newer entries |
| Dart | `compare_versions` | sorted by it |
| Swift | `TagOrder`, then SemVer, not the formatter's order | Git tags: yes. Package registries: no sort found; not guaranteed |
| PEP 440 | the `pep440_rs` order | sorted by it |

Composer's `compare` oracle op is this stripped comparison: the raw order gives `v1.2.0` an empty
core, and the Rust order is only reachable through `<=b` and `!=b`, which strip (`>=b` bounds at
`b-dev`).

### 4.3 Up to date

Stated once, over any `satisfies`, in `formal/Deps/Spec/Heuristic.lean`:

- a requirement without `^` is up to date exactly when `latest` satisfies it;
- a satisfied requirement that does not start with `^` is up to date;
- `^M.m.p`, with or without whitespace after the `^`, checks its upper bound only, and another major
  is outdated. The bound is a parameter of the statement: npm's (the leftmost non-zero component) for
  every ecosystem but Dart, and pub's next breaking version for Dart.

The two caret facts are stated for three plain numbers below `2^64 - 1` on both sides, each with or
without a leading `v` or `V`, which changes nothing (#2683: Composer publishes `v8.2.2`).
For any other `latest` the code drops one leading `v` or `V` and everything from the first `-` or
`+`, compares the first component with that of the requirement as text, reads at most three
components, counting a missing one as `0`, and answers up to date when one of them is not a number.

No statement covers the other shapes. A single-token caret (`^1`, `^1.5`, `^0.0.3-beta`) is also
decided by the upper bound alone, never by `satisfies`: another first component is outdated, and a
bound that cannot be read or built is up to date. Only a compound text (whitespace, `|`, `,` or
another comparator after the `^`) is up to date when `latest` satisfies the requirement or the
requirement with its caret floors relaxed. So Dart `^0.0.3` / `0.0.9` is satisfied and up to date,
and PyPI `^1.5` / `1.4.9` is up to date without being satisfied.

### 4.4 Documented forms

One `<eco>DocumentedForms` statement per ecosystem, which ties `satisfies` to the text as the
documentation reads it, without the model's requirement parser. Sources retrieved 2026-12-24.

| Ecosystem | Source | Forms |
|---|---|---|
| Composer | <https://getcomposer.org/doc/articles/versions.md> | comparators, AND, OR, hyphen, `^a.b.c`, `~a.b`, `~a.b.c`, `a.b.*`, a bare exact version, the `-dev` bound of `>=` and `<` |
| Go | <https://go.dev/ref/mod> ("Versions", "Pseudo-versions"), <https://semver.org/> §11 | canonical exact version; precedence |
| Gradle | <https://docs.gradle.org/current/userguide/dependency_versions.html>, <https://docs.gradle.org/current/userguide/rich_versions.html> | `[a,b]`, `[a,b)`, `]a,b[`, `a.+`, `a!!` |
| Dart | <https://dart.dev/tools/pub/dependencies>, <https://pub.dev/packages/pub_semver> | `^a.b.c`, `>=a <b`, single comparators, `any` |
| Swift | <https://github.com/swiftlang/swift-package-manager/blob/main/Sources/Runtimes/PackageDescription/PackageDependency.swift>, <https://docs.rs/semver/1.0.28/semver/struct.VersionReq.html> | `from:`, `.upToNextMajor`, `.upToNextMinor`, `..<`, `...`, `exact:` |
| PEP 440 | <https://packaging.python.org/en/latest/specifications/version-specifiers/>, <https://python-poetry.org/docs/dependency-specification/> | every operator except `===`, plus `^` and `~` |

## 5. What the statements do not guarantee

> [!warning] Show this section to the user with the statements
> All statements are about the Lean model. The link to the Rust code is a differential test on
> random inputs, not a proof.

### 5.1 Where the code deviates from the documentation

A row is outside the premise of its `DocumentedForms` statement, unless it says "stated": then the
statement says what the code does, and approving it accepts the deviation. A further deviation
narrows the premise or is marked "stated", **and** adds a row; never only the first.

| Ecosystem | Not guaranteed |
|---|---|
| Composer | `^a.b.c` whose locked (incremented) component is `2^64 - 1` satisfies nothing; this is outside the premise |
| Composer | comparators, hyphen ranges, an exact version and the candidate read a numeric component of `2^64` or more as `0` (`>=18446744073709551616.0` admits `1.0`); `^`, `~` and wildcard with such a component satisfy nothing |
| Composer | `>=`, `<`, AND, OR, tilde, wildcard, hyphen and exact forms are stated for stable candidates only; `>`, `<=`, `!=` and `^a.b.c` for every version text; the `-dev` bound of `>=` and `<` for every version text that is not a branch name |
| Composer | a bound with a pre-release or stability suffix, or with a leading `v`, is outside the documented forms |
| Composer | branch names are outside the `-dev` bound form: `<2.0` admits `dev-master` and `<1.2.3` admits `1.2.x-dev`, which Composer rejects |
| Composer | stated: `<=` admits `dev-*` branch names (`<=2.0` admits `dev-master`) |
| Composer | stated: a numeric branch `a.b.x-dev` is read as `a.b.0` by `>`, `<=`, `!=` and `^a.b.c`, while Composer reads `a.b.9999999.9999999-dev` (`>1.2.0` and `!=1.2.0` reject `1.2.x-dev`, `<=1.2.3` admits it, `^1.2.3` rejects it, `^0.0.0` admits `0.0.x-dev`) |
| Composer | `^1.2.3+b`, a bound with build metadata, admits `1.2.3-beta`, which Composer rejects |
| Composer | the denotation covers canonical text only: AND as one space or `,`, OR as ` \|\| `, no `@flag` alone as a clause; spaced operators (`>= 1.0`), a single `\|` and hyphen ranges inside a longer text are not covered |
| Composer | the denotation covers at most one leading `v` on the candidate (`vv1.0` satisfies `1.0 \|\| 2.0`, not `1.0`) |
| Go | the prefix match is this project's own; `compare_versions` is not transitive |
| Go | a version component of `2^64` or more is not parsed |
| Go | build metadata other than `+incompatible` is not ordered (SemVer ignores it); the documented forms have no build metadata |
| Gradle | an exclusive upper bound admits versions that start with it (`[1.0,2.0)` admits `2.0-rc1`; documented as a prefix exclude) |
| Gradle | a bare `a` is matched exactly, although Gradle reads it as a floor (`require`); no statement covers it |
| Gradle | a `-SNAPSHOT` pin, `a!!` included, is satisfied by every version |
| Gradle | `a.+` also admits `a` itself |
| Gradle | unions; versions are ordered by Maven's comparator, not Gradle's own rules |
| Gradle | `a.+` is stated only for `a` not ending in `.` (`1..+` admits `1`) |
| Gradle | `a!!` is stated only when `a` is not a `latest.*` selector, which is a status, not a version |
| Gradle | the two-bound forms are stated only for `a` below `b` |
| Gradle | bounds and versions of the documented forms hold letters, digits, `.` and `-` only |
| Dart | clauses written with no whitespace between them are read as one (`>=1.0.0<2.0.0` admits `3.0.0`) |
| Dart | a pre-release `<=` bound beside a `<` of the same release is not merged (`<=2.0.0-b <2.0.0` rejects `2.0.0-a`, which `pub_semver` admits); no documented form has both |
| Dart | an operand that does not start with a digit is outside the documented forms |
| Dart | the caret form is stated for a floor `a.b.c` of numbers without pre-release or build and a candidate `x.y.…`, with `a`, `b`, `x`, `y` below `2^64` |
| Swift | pre-release handling is that of the `semver` crate, not SwiftPM's |
| Swift | the `Package.swift` forms are stated for releases with components below `2^64` and no leading zeros only; no documented statement covers a pre-release |
| Swift | `.upToNextMinor` of a minor of `2^64 - 1` has no upper bound, so later majors are admitted |
| PEP 440 | `<V` with a pre-release `V` rejects the earlier pre-releases of the same release (`<1.0rc1` rejects `1.0b1`) |
| PEP 440 | `<E!V` rejects a pre-release or development release with the same release numbers in a lower epoch (`<1!1.0` rejects `1.0a1`, although it admits `1.0`); the documented `<V` therefore leaves out every pre- or development candidate of the same release numbers when `V` is one or has a higher epoch |
| PEP 440 | `>V` with a pre-release or development `V` without a post segment rejects a post-release of the same release (`>1.0a1` and `>1.0.dev1` reject `1.0.post1`) |
| PEP 440 | pre-releases are not excluded implicitly (`>=1.0` admits `1.1a1`): the statements describe the match relation only, not candidate selection |
| PEP 440 | `===` compares normalised text |
| PEP 440 | a development number of `2^64 - 1` ties with no development release (`==1.0a1.dev18446744073709551615` admits `1.0a1`) |

### 5.2 Statements that do not reach common forms

| Form | Not guaranteed |
|---|---|
| `^1`, `^1.5` and other single-token carets that are not three numeric components, common in Composer and PyPI | no up-to-date statement covers them |
| compound text holding `^`, other than `^a.b.c \|\| @flag` | no up-to-date statement covers it |
| `latest` with a suffix, or with other than three components, under a caret requirement | no up-to-date statement covers it (section 4.3) |
| Composer union that holds an AND group or a `^`, `~`, wildcard or bare clause | no statement says which versions are explicitly excluded without being named by a `!=` |
| PEP 440 bare `*`, `1.*` and `=V` | covered by the denotation only, by no documented form |
| Poetry `^` and `~` on an operand that is not one to three numbers below `2^64 - 1` | covered by the denotation only |

### 5.3 Modelling choices

| Choice | Effect |
|---|---|
| `Pep440Matcher` (`deps-core`) is not modelled | the production path is `deps-pypi` with `pep440_rs`, which is modelled |
| The Composer in-use version chosen without a lock file is not modelled | covered by Rust tests only |
| Build metadata is parsed but not compared in `Model/Semver.lean` | Go rejects a version with it; Swift drops it |
| O4 premises | section 4.2: not guaranteed for Go, Swift registries, and Gradle with a moved `<release>` |
| The pre-release policy is an input of `latest_satisfying` (`stableOnly`, taken from Rust's `requirement_opts_into_prereleases`) | the Composer and PyPI opt-in rules are not modelled and not compared |

## 6. Verification interface

- `formal/Oracle.lean` ops: `compare`, `try_compare`, `requirement`, `latest_satisfying`,
  `explicitly_excluded` (now takes `ecosystem`) and `swift_bound` `{form, lower, upper}`, where
  `form` is `from`, `upToNextMajor`, `upToNextMinor`, `exact`, `halfOpen` or `closed`, and
  `upper` is read by the last two.
- The differential harness reaches private code through public paths only.

## 7. Acceptance criteria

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

## 8. Edge cases

| Case | Behaviour |
|---|---|
| Numeric component written with a leading `+` | `parse::<u64>` accepts it; the models that parse this way do too |
| Component of `2^64 - 1` in a Dart or Swift caret, the heuristic, or a `Package.swift` bound | no upper bound |
| `2^64 - 1` as the locked (incremented) component of a Composer caret | recognised, satisfies nothing; elsewhere it is accepted (`^1.18446744073709551615.0`) |
| A component of `2^64` or more in a Composer caret | satisfies nothing, wherever it is |
| `2^64 - 1` as the incremented component of a PyPI caret | not recognised |
| Version with `v` prefix (Swift) | ordered, but satisfies no requirement |
| Requirement over 256 bytes | not covered |

## 9. Delivery

- Order: shared models and skeletons; then models and harness until the differential tests show no
  divergence; then statements and witnesses (each evaluated on concrete values before any proof);
  then proofs.
- After the statements (before the proofs) the user reads this spec and the statements. That read
  is not binding and approves nothing.
- The critic reviews `Deps/Model/` and `Deps/Spec/`, and the reviewer reviews them too, **before**
  the user's binding approval, because a later edit voids it.
- One binding approval covers VORD-001 to VORD-012: new files change the statements digest, so
  the Phase 1 approval lapses.
- Cut rule: WHEN no other ecosystem is still making progress THE lead SHALL give every unfinished
  ecosystem one more round and then cut it, for both the L0 and the proof stage. A cut removes its
  Lean files, harness module, registration lines and rows here, and its `Closes` line; the issue
  stays open without assignee. Swift cuts VORD-010 and VORD-012 together. Never instead of a cut:
  a lower target, a weaker statement, a narrower generator or an exception entry.
- The pull request is merged by squash: only its head passes the gate.

## 10. Agent boundaries

- **Always**: run the gate and the differential tests after editing `formal/`.
- **Ask first**: any change to `Deps/Model/` or `Deps/Spec/` after approval (it voids it); any
  edit of a Phase 1 model or statement file.
- **Never**: approve statements as an agent, weaken an approved statement, add an axiom, lower a
  target, or change a comparator to make a proof close.

## 11. Success criteria

- [ ] VORD-006 to VORD-012 approved by a human and proved without `sorry`.
- [ ] VORD-001 to VORD-005 approved again with the new digest.
- [ ] `formal` jobs green, 5000 cases per op on pull requests, 20000 nightly.
