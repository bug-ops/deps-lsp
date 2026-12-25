import Deps.Model.Go
import Deps.Spec.Order
import Deps.Spec.Heuristic

/-!
# Go statements (VORD-007)

The documented forms follow the Go Modules Reference, "Versions" and "Pseudo-versions"
(https://go.dev/ref/mod), and SemVer 2.0.0 §11 (https://semver.org/), retrieved 2026-12-24.
-/

namespace Deps.Spec

open Deps.Model

/-- A version `try_compare_versions` parses: it can be compared with itself. -/
abbrev GoVersion := { v : Str // (Go.tryCompare v v).isSome = true }

/-- VORD-007: the parsed versions are totally preordered, and any other pair has no answer. -/
def goTotalPreorder : Prop :=
  (∀ a b : Str, (Go.tryCompare a b).isSome = true ↔
    (Go.tryCompare a a).isSome = true ∧ (Go.tryCompare b b).isSome = true) ∧
  ∃ cmp : GoVersion → GoVersion → Ordering,
    (∀ a b : GoVersion, Go.tryCompare a.val b.val = some (cmp a b)) ∧ IsTotalPreorder cmp

/-- The premise of `goTotalPreorder` is reachable: two different versions parse. -/
theorem goOrder_witness :
    ∃ a b : GoVersion, Go.tryCompare a.val b.val = some .lt :=
  ⟨⟨['v', '1', '.', '0', '.', '0'], by decide⟩, ⟨['v', '2', '.', '0', '.', '0'], by decide⟩,
    by decide⟩

/-- VORD-007: when both versions parse strictly and neither has a pre-release,
`compare_versions` gives the same answer. -/
def goCompareAgreement : Prop :=
  ∀ (a b : Str) (x y : Semver.Version), Go.strictSemver a = some x → Go.strictSemver b = some y →
    x.pre = [] → y.pre = [] → Go.tryCompare a b = some (Go.compareVersions a b)

/-- The premises of `goCompareAgreement` hold for `v1.2.10` and `v1.2.9+incompatible`. -/
theorem goCompareAgreement_witness :
    ∃ (a b : Str) (x y : Semver.Version), Go.strictSemver a = some x ∧
      Go.strictSemver b = some y ∧ x.pre = [] ∧ y.pre = [] ∧ Go.compareVersions a b = .gt :=
  ⟨['v', '1', '.', '2', '.', '1', '0'], 'v' :: '1' :: '.' :: '2' :: '.' :: '9' :: Go.incompatible,
    ⟨1, 2, 10, [], []⟩, ⟨1, 2, 9, [], []⟩, by decide⟩

/-- VORD-007: `compare_versions` is a total preorder on all strings, and a text it cannot read
is below every text it can. -/
def goCompareTotalPreorder : Prop :=
  IsTotalPreorder Go.compareVersions ∧
  ∀ a b : Str, Go.comparisonKey a = none → (Go.comparisonKey b).isSome = true →
    Go.compareVersions a b = .lt

/-- The premise of the second half of `goCompareTotalPreorder` holds for `v15` and `v2.0.0`. -/
theorem goCompareTotalPreorder_witness :
    ∃ a b : Str, Go.comparisonKey a = none ∧ (Go.comparisonKey b).isSome = true :=
  ⟨['v', '1', '5'], ['v', '2', '.', '0', '.', '0'], by decide⟩

/-- The premise of the denotation: recognised and within the length cap. -/
def GoAccepted (r : Str) : Prop :=
  Go.recognised r = true ∧ isBounded r = true

/-- `v` is the text `r`, or continues it with `.`, `-` or `+`. -/
def GoExtends (v r : Str) : Prop :=
  v = r ∨ ∃ c rest, v = r ++ c :: rest ∧ (c = '.' ∨ c = '-' ∨ c = '+')

/-- VORD-007: `satisfies` is the text or a continuation of it; there is no matcher exactly for a
pseudo-version and for a text that does not parse; a matcher agrees with `satisfies`; and "up to
date" is `satisfies`. "Already resolves to" is the matcher answering `true`, by the shared
default. A recognised text is never a templating placeholder. -/
def goDenotation : Prop :=
  ∀ r v : Str, GoAccepted r →
    (Go.satisfies v r = true ↔ GoExtends v r) ∧
    (Go.compiledMatches v r = none ↔
      Go.isPseudoVersion r = true ∨ Go.tryCompare r r = none) ∧
    (∀ b, Go.compiledMatches v r = some b → b = Go.satisfies v r) ∧
    Heuristic.upToDate .leftmostNonZero Go.satisfies r v = Go.satisfies v r

/-- The premise of `goDenotation` holds for a pin that admits `v1.2.3+incompatible` and rejects
`v1.2.30`, and for a pseudo-version, which has no matcher. -/
theorem goDenotation_witness :
    ∃ r v w p : Str, GoAccepted r ∧ Go.satisfies v r = true ∧ Go.satisfies w r = false ∧
      Go.compiledMatches v r = some true ∧ GoAccepted p ∧ Go.compiledMatches p p = none :=
  ⟨['v', '1', '.', '2', '.', '3'], 'v' :: '1' :: '.' :: '2' :: '.' :: '3' :: Go.incompatible,
    ['v', '1', '.', '2', '.', '3', '0'],
    ['v', '0', '.', '0', '.', '0', '-', '2', '0', '1', '9', '1', '1', '0', '9', '0', '2', '1',
      '9', '3', '1', '-', 'd', 'a', 'a', '7'],
    by unfold GoAccepted; decide⟩

/-- A numeric component of a version: digits without a leading zero, below `2^64`. -/
def GoNumeral (s : Str) : Prop :=
  isNumeric s = true ∧ natOf s < 18446744073709551616 ∧ (s.head? = some '0' → s = ['0'])

/-- A SemVer §9 pre-release identifier. -/
def GoIdentifier (s : Str) : Prop :=
  s ≠ [] ∧ (∀ c ∈ s, c.isAlphanum = true ∨ c = '-') ∧
    (isNumeric s = true → s.head? = some '0' → s = ['0'])

/-- The parts of a canonical version `vMAJOR.MINOR.PATCH[-pre]`. -/
structure GoText where
  /-- The first component. -/
  major : Str
  /-- The second component. -/
  minor : Str
  /-- The third component. -/
  patch : Str
  /-- The pre-release identifiers; empty for a release. -/
  pre : List Str
  deriving DecidableEq, Repr

/-- Every part is well formed. -/
def GoText.Canonical (v : GoText) : Prop :=
  GoNumeral v.major ∧ GoNumeral v.minor ∧ GoNumeral v.patch ∧ ∀ id ∈ v.pre, GoIdentifier id

/-- The version as `go.mod` writes it. -/
def GoText.text (v : GoText) : Str :=
  'v' :: dotted v.major v.minor v.patch ++
    if v.pre = [] then [] else '-' :: List.intercalate ['.'] v.pre

/-- Nothing, or `+incompatible`. -/
def GoMarker (m : Str) : Prop :=
  m = [] ∨ m = Go.incompatible

/-- SemVer §11.4.1-3: digits by value, below any other identifier; others in ASCII order. -/
def goIdentifierPrecedence (a b : Str) : Ordering :=
  match isNumeric a, isNumeric b with
  | true, true => compare (natOf a) (natOf b)
  | true, false => .lt
  | false, true => .gt
  | false, false => cmpStr a b

/-- SemVer §11.3 and §11.4: a release is above its pre-releases; otherwise the first different
identifier decides, then the longer list. -/
def goPreReleasePrecedence : List Str → List Str → Ordering
  | [], [] => .eq
  | [], _ :: _ => .gt
  | _ :: _, [] => .lt
  | a :: as, b :: bs => lexCmp goIdentifierPrecedence (a :: as) (b :: bs)

/-- SemVer §11 precedence of two canonical versions. -/
def goPrecedence (v w : GoText) : Ordering :=
  (compare (natOf v.major) (natOf w.major)).then <|
    (compare (natOf v.minor) (natOf w.minor)).then <|
      (compare (natOf v.patch) (natOf w.patch)).then (goPreReleasePrecedence v.pre w.pre)

/-- The `yyyymmddhhmmss` of a pseudo-version. -/
def GoStamp (s : Str) : Prop :=
  s.length = 14 ∧ isNumeric s = true

/-- The revision of a pseudo-version. -/
def GoRevision (s : Str) : Prop :=
  s ≠ [] ∧ ∀ c ∈ s, c.isAlphanum = true

/-- One of the three pseudo-version forms: `vX.0.0-stamp-rev`, `vX.Y.Z-pre.0.stamp-rev` or
`vX.Y.(Z+1)-0.stamp-rev`. -/
def GoPseudoForm (v : GoText) (stamp revision : Str) : Prop :=
  let last := stamp ++ '-' :: revision
  (v.minor = ['0'] ∧ v.patch = ['0'] ∧ v.pre = [last]) ∨ ∃ base, v.pre = base ++ [['0'], last]

/-- VORD-007, the documented forms, stated on the text without the model's parser. A canonical
version is recognised; a canonical release admits and matches only itself; canonical versions are
ordered by SemVer precedence, `+incompatible` aside; the shorthands `vX` and `vX.Y` are queries
with no matcher; and a pseudo-version has no matcher and sorts by its time. -/
def goDocumentedForms : Prop :=
  (∀ (v : GoText) (m : Str), v.Canonical → GoMarker m → Go.recognised (v.text ++ m) = true) ∧
  (∀ (v w : GoText) (m : Str), v.Canonical → w.Canonical → v.pre = [] → w.pre = [] →
    GoMarker m →
      (Go.satisfies (v.text ++ m) (w.text ++ m) = true ↔ v = w) ∧
      Go.compiledMatches (v.text ++ m) (w.text ++ m) =
        some (Go.satisfies (v.text ++ m) (w.text ++ m))) ∧
  (∀ (v w : GoText) (m n : Str), v.Canonical → w.Canonical → GoMarker m → GoMarker n →
    Go.tryCompare (v.text ++ m) (w.text ++ n) = some (goPrecedence v w)) ∧
  (∀ x major minor : Str, GoNumeral major → GoNumeral minor →
    Go.compiledMatches x ('v' :: major) = none ∧
    Go.compiledMatches x ('v' :: major ++ '.' :: minor) = none) ∧
  (∀ (x : Str) (v : GoText) (stamp revision m : Str), v.Canonical → GoStamp stamp →
    GoRevision revision → GoPseudoForm v stamp revision → GoMarker m →
      Go.compiledMatches x (v.text ++ m) = none) ∧
  (∀ (v w : GoText) (stamp stamp' revision revision' : Str) (base : List Str),
    v.Canonical → w.Canonical → GoStamp stamp → GoStamp stamp' → GoRevision revision →
    GoRevision revision' → v.major = w.major → v.minor = w.minor → v.patch = w.patch →
    v.pre = base ++ [stamp ++ '-' :: revision] → w.pre = base ++ [stamp' ++ '-' :: revision'] →
    cmpStr stamp stamp' = .lt → Go.tryCompare v.text w.text = some .lt)

/-- Every premise of `goDocumentedForms` can hold: two releases, and two pseudo-versions of the
base `v1.2.4-0` a second apart. -/
theorem goDocumented_witness :
    ∃ (v w p q : GoText) (stamp stamp' revision : Str),
      v.Canonical ∧ w.Canonical ∧ v.pre = [] ∧ w.pre = [] ∧ v ≠ w ∧ GoMarker Go.incompatible ∧
      p.Canonical ∧ q.Canonical ∧ GoStamp stamp ∧ GoStamp stamp' ∧ GoRevision revision ∧
      GoPseudoForm p stamp revision ∧ p.pre = [['0']] ++ [stamp ++ '-' :: revision] ∧
      q.pre = [['0']] ++ [stamp' ++ '-' :: revision] ∧ cmpStr stamp stamp' = .lt := by
  let stamp : Str := ['2', '0', '1', '9', '1', '1', '0', '9', '0', '2', '1', '9', '3', '1']
  let stamp' : Str := ['2', '0', '1', '9', '1', '1', '0', '9', '0', '2', '1', '9', '3', '2']
  let revision : Str := ['d', 'a', 'a', '7']
  refine ⟨⟨['1'], ['2'], ['3'], []⟩, ⟨['1'], ['2'], ['4'], []⟩,
    ⟨['1'], ['2'], ['4'], [['0'], stamp ++ '-' :: revision]⟩,
    ⟨['1'], ['2'], ['4'], [['0'], stamp' ++ '-' :: revision]⟩, stamp, stamp', revision, ?_⟩
  unfold GoText.Canonical GoNumeral GoIdentifier GoStamp GoRevision GoMarker GoPseudoForm
  exact ⟨by decide, by decide, rfl, rfl, by decide, .inr rfl, by decide, by decide, by decide,
    by decide, by decide, .inr ⟨[], rfl⟩, rfl, rfl, by decide⟩

end Deps.Spec
