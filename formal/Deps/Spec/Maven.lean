import Deps.Model.Maven
import Deps.Spec.Order

/-!
# Maven statements (VORD-001, VORD-002, VORD-003)
-/

namespace Deps.Spec

open Deps.Model

/-- What a lower edge requires under the comparator `cmp`. -/
def AboveEdge (cmp : Str → Str → Ordering) (v : Str) : Edge → Prop
  | .open => True
  | .incl b => cmp v b ≠ .lt
  | .excl b => cmp v b = .gt

/-- What an upper edge requires. -/
def BelowEdge (cmp : Str → Str → Ordering) (v : Str) : Edge → Prop
  | .open => True
  | .incl b => cmp v b ≠ .gt
  | .excl b => cmp v b = .lt

/-- The set one interval denotes. An inverted interval denotes nothing. -/
def InRange (cmp : Str → Str → Ordering) (v : Str) : Range → Prop
  | .exact t => cmp v t = .eq
  | .interval lower upper => AboveEdge cmp v lower ∧ BelowEdge cmp v upper
  | .empty => False

/-- VORD-001: Maven's version order is a total preorder on all strings. -/
def mavenTotalPreorder : Prop :=
  IsTotalPreorder Maven.compareVersions

/-- A numeric segment equal to zero. -/
def isZeroSeg (s : Maven.Seg) : Bool :=
  s == .num 0

/-- `a` without the zero segments it has beyond the length of `b`. -/
def dropExcessZeros (a b : List Maven.Seg) : List Maven.Seg :=
  a.take b.length ++ (a.drop b.length).filter fun s => !isZeroSeg s

/-- VORD-002: the range comparator is the total order applied after removing the zero segments
one version has beyond the other. -/
def mavenRangeDropsExcessZeros : Prop :=
  ∀ a b : Str,
    Maven.compareForRange a b =
      padCmp Maven.cmpSeg Maven.release
        (dropExcessZeros (Maven.segments a) (Maven.segments b))
        (dropExcessZeros (Maven.segments b) (Maven.segments a))

/-- VORD-002: `try_compare_versions` answers exactly when the two orders agree. -/
def mavenTryCompareAgreement : Prop :=
  ∀ (a b : Str) (o : Ordering),
    Maven.tryCompare a b = some o ↔
      Maven.compareVersions a b = o ∧ Maven.compareForRange a b = o

/-- VORD-002: the range comparator is reflexive and antisymmetric. -/
def mavenRangeSymmetric : Prop :=
  (∀ a, Maven.compareForRange a a = .eq) ∧
    ∀ a b, Maven.compareForRange a b = (Maven.compareForRange b a).swap

/-- VORD-002: the two orders differ, and the range comparator is not transitive. -/
def mavenRangeNotTransitive : Prop :=
  (∃ a b : Str, Maven.compareVersions a b ≠ Maven.compareForRange a b) ∧
    ∃ a b c : Str,
      Maven.compareForRange a b ≠ .gt ∧ Maven.compareForRange b c ≠ .gt ∧
        Maven.compareForRange a c = .gt

/-- The premise of VORD-003: recognised and within the length cap. -/
def MavenAccepted (r : Str) : Prop :=
  Maven.recognised r = true ∧ isBounded r = true

/-- VORD-003, ranges: all four questions are membership in the union of the intervals, under
the range comparator. -/
def mavenRangeDenotation : Prop :=
  ∀ r : Str, MavenAccepted r → Maven.isRange r = true →
    ∃ ranges, Maven.parseRange r = some ranges ∧ ∀ v : Str,
      let denoted := ∃ range ∈ ranges, InRange Maven.compareForRange v range
      (Maven.satisfies v r = true ↔ denoted) ∧
      (Maven.compiledMatches v r = some true ↔ denoted) ∧
      (Maven.compiledMatches v r).isSome = true ∧
      (Maven.alreadyResolvesTo v r = true ↔ denoted) ∧
      (Maven.upToDate r v = true ↔ denoted)

/-- VORD-003, bare versions: `satisfies` and "up to date" are a literal match, while the
matcher uses the range comparator and admits everything for a snapshot pin. -/
def mavenBareDenotation : Prop :=
  ∀ r : Str, MavenAccepted r → Maven.isRange r = false → ∀ v : Str,
    let snapshot := Maven.isSnapshot r = true ∨ Maven.isTimestampedSnapshot r = true
    let denoted := snapshot ∨ Maven.compareForRange v r = .eq
    (Maven.satisfies v r = true ↔ v = r) ∧
    (Maven.compiledMatches v r = some true ↔ denoted) ∧
    (Maven.compiledMatches v r).isSome = true ∧
    (Maven.alreadyResolvesTo v r = true ↔ denoted) ∧
    (Maven.upToDate r v = true ↔ v = r)

/-- VORD-003 is not vacuous for ranges: an accepted union with a member and a non-member. -/
theorem mavenRange_witness :
    ∃ r v w : Str, MavenAccepted r ∧ Maven.isRange r = true ∧
      Maven.satisfies v r = true ∧ Maven.satisfies w r = false :=
  ⟨['[', '1', ',', '2', ')', ',', '[', '3', ']'], ['1', '.', '5'], ['2'],
    by unfold MavenAccepted; decide, by decide, by decide, by decide⟩

/-- VORD-003 is not vacuous for bare versions. -/
theorem mavenBare_witness :
    ∃ r : Str, MavenAccepted r ∧ Maven.isRange r = false ∧ Maven.satisfies r r = true :=
  ⟨['1', '.', '0'], by unfold MavenAccepted; decide, by decide, by decide⟩

/-- VORD-003, the meaning of range text, after "Dependency Version Requirement Specification"
of the Maven POM reference: `[a]`, `[a,)`, `(,b]`, `[a,b)` and unions, with "below" read as the
range comparator. Stated on the text, without the model's requirement parser, for text that is
recognised and bounded. -/
def mavenDocumentedRanges : Prop :=
  ∀ v a b : Str, isPlain a = true → isPlain b = true →
    (MavenAccepted (pinText a) →
      (Maven.satisfies v (pinText a) = true ↔ Maven.compareForRange v a = .eq)) ∧
    (∀ i, MavenAccepted (minimumText i a) →
      (Maven.satisfies v (minimumText i a) = true ↔ NotBelow Maven.compareForRange i v a)) ∧
    (∀ i, MavenAccepted (maximumText i b) →
      (Maven.satisfies v (maximumText i b) = true ↔ NotAbove Maven.compareForRange i v b)) ∧
    (Maven.compareForRange a b = .lt → ∀ i j, MavenAccepted (betweenText i j a b) →
      (Maven.satisfies v (betweenText i j a b) = true ↔
        NotBelow Maven.compareForRange i v a ∧ NotAbove Maven.compareForRange j v b)) ∧
    (∀ i j, MavenAccepted (maximumText i a ++ ',' :: minimumText j b) →
      (Maven.satisfies v (maximumText i a ++ ',' :: minimumText j b) = true ↔
        NotAbove Maven.compareForRange i v a ∨ NotBelow Maven.compareForRange j v b))

/-- Every premise of `mavenDocumentedRanges` holds for `1.0` and `2.0`. -/
theorem mavenDocumented_witness :
    ∃ a b : Str, isPlain a = true ∧ isPlain b = true ∧ Maven.compareForRange a b = .lt ∧
      MavenAccepted (pinText a) ∧ MavenAccepted (minimumText true a) ∧
      MavenAccepted (maximumText true b) ∧ MavenAccepted (betweenText true false a b) ∧
      MavenAccepted (maximumText true a ++ ',' :: minimumText true b) :=
  ⟨['1', '.', '0'], ['2', '.', '0'], by unfold MavenAccepted; decide⟩

end Deps.Spec
