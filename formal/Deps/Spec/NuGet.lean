import Deps.Model.NuGet
import Deps.Spec.Maven

/-!
# NuGet statements (VORD-001, VORD-003, VORD-005)
-/

namespace Deps.Spec

open Deps.Model

/-- VORD-001: NuGet's order is a total preorder on all strings, for any lowercasing. -/
def nugetTotalPreorder : Prop :=
  ∀ lower : Str → Str, IsTotalPreorder (NuGet.compareVersionsWith lower)

/-- The set a floating version denotes. -/
def InFloat (v : Str) (p : NuGet.Float) : Prop :=
  ((NuGet.parse v).pre = [] ∨ ∃ label, p.label = some label ∧ NuGet.labelStartsWith v label = true) ∧
    (NuGet.core (NuGet.parse v)).take p.fixed = (NuGet.core (NuGet.parse p.floor)).take p.fixed ∧
    NuGet.compareVersions v p.floor ≠ .lt

/-- The premise of VORD-003: recognised and within the length cap. -/
def NuGetAccepted (r : Str) : Prop :=
  NuGet.recognised r = true ∧ isBounded r = true

/-- VORD-003, floating requirements. Text NuGet cannot float denotes nothing, and no matcher is
compiled for it: the answer is "cannot be evaluated", not "no match". -/
def nugetFloatDenotation : Prop :=
  ∀ r : Str, NuGetAccepted r → NuGet.isFloating r = true → ∀ v : Str,
    let denoted := ∃ p, NuGet.parseFloat r = some p ∧ InFloat v p
    (NuGet.satisfies v r = true ↔ denoted) ∧
    (NuGet.compiledMatches v r = some true ↔ denoted) ∧
    (NuGet.compiledMatches v r).isSome = (NuGet.parseFloat r).isSome ∧
    (NuGet.alreadyResolvesTo v r = true ↔ denoted) ∧
    (NuGet.upToDate r v = true ↔ denoted)

/-- What "already resolves" means for a range: `v` is its inclusive lower bound. -/
def IsLowerBound (range : Range) (v : Str) : Prop :=
  match range with
  | .exact t => NuGet.compareVersions t v = .eq
  | .interval (.incl b) _ => NuGet.compareVersions b v = .eq
  | _ => False

/-- What "up to date" means for a range: with no upper bound, `latest` is not above the floor;
otherwise `latest` is in the range. -/
def IsCurrent (range : Range) (latest : Str) : Prop :=
  match range with
  | .interval (.incl b) .open => NuGet.compareVersions latest b ≠ .gt
  | .interval (.excl b) .open => NuGet.compareVersions latest b ≠ .gt
  | _ => InRange NuGet.compareVersions latest range

/-- VORD-003, floors, pins and intervals. -/
def nugetRangeDenotation : Prop :=
  ∀ r : Str, NuGetAccepted r → NuGet.isFloating r = false →
    ∃ range, NuGet.parseRange r = some range ∧ ∀ v : Str,
      let denoted := InRange NuGet.compareVersions v range
      (NuGet.satisfies v r = true ↔ denoted) ∧
      (NuGet.compiledMatches v r = some true ↔ denoted) ∧
      (NuGet.compiledMatches v r).isSome = true ∧
      (NuGet.alreadyResolvesTo v r = true ↔ IsLowerBound range v) ∧
      (NuGet.upToDate r v = true ↔ IsCurrent range v)

/-- VORD-005: `resolve_float` returns a highest matching version, and `none` exactly when
nothing matches or the text does not float. -/
def nugetResolveFloatMax : Prop :=
  ∀ (versions : List Str) (pattern : Str),
    match NuGet.resolveFloat versions pattern with
    | some v => ∃ p, NuGet.parseFloat pattern = some p ∧ v ∈ versions ∧ InFloat v p ∧
        ∀ w ∈ versions, InFloat w p → NuGet.compareVersions w v ≠ .gt
    | none => ∀ p, NuGet.parseFloat pattern = some p → ∀ w ∈ versions, ¬ InFloat w p

/-- VORD-003 is not vacuous for floating requirements. -/
theorem nugetFloat_witness :
    ∃ r v : Str, NuGetAccepted r ∧ NuGet.isFloating r = true ∧ NuGet.satisfies v r = true :=
  ⟨['1', '.', '*'], ['1', '.', '2'], by unfold NuGetAccepted; decide, by decide, by decide⟩

/-- VORD-003 is not vacuous for ranges. -/
theorem nugetRange_witness :
    ∃ r v w : Str, NuGetAccepted r ∧ NuGet.isFloating r = false ∧
      NuGet.satisfies v r = true ∧ NuGet.satisfies w r = false :=
  ⟨['[', '1', ',', '2', ')'], ['1', '.', '5'], ['2'],
    by unfold NuGetAccepted; decide, by decide, by decide, by decide⟩

/-- VORD-005 is not vacuous: a pattern picks the highest of two matches. -/
theorem nugetResolveFloat_witness :
    NuGet.resolveFloat [['1', '.', '1'], ['1', '.', '2'], ['2', '.', '0']] ['1', '.', '*'] =
      some ['1', '.', '2'] := by
  decide

/-- VORD-003, the meaning of range text, after the interval notation table of "NuGet package
versioning": a bare version is an inclusive minimum and `[a]` is exact. Stated on the text,
without the model's requirement parser, for text that is recognised and bounded. -/
def nugetDocumentedRanges : Prop :=
  ∀ v a b : Str, isPlain a = true → isPlain b = true →
    (NuGetAccepted a → (NuGet.satisfies v a = true ↔ NuGet.compareVersions v a ≠ .lt)) ∧
    (NuGetAccepted (pinText a) →
      (NuGet.satisfies v (pinText a) = true ↔ NuGet.compareVersions v a = .eq)) ∧
    (∀ i, NuGetAccepted (minimumText i a) →
      (NuGet.satisfies v (minimumText i a) = true ↔ NotBelow NuGet.compareVersions i v a)) ∧
    (∀ i, NuGetAccepted (maximumText i b) →
      (NuGet.satisfies v (maximumText i b) = true ↔ NotAbove NuGet.compareVersions i v b)) ∧
    (NuGet.compareVersions a b = .lt → ∀ i j, NuGetAccepted (betweenText i j a b) →
      (NuGet.satisfies v (betweenText i j a b) = true ↔
        NotBelow NuGet.compareVersions i v a ∧ NotAbove NuGet.compareVersions j v b))

/-- VORD-003: `M.*` floats over the releases of major `M` (documented as "any M.x.y version");
`M*` is the plain minimum `M0` (NuGet.Client `FloatRange.cs`, not in the documentation page).
For text that is recognised and bounded. -/
def nugetDocumentedStar : Prop :=
  ∀ v major : Str, isNumeric major = true → natOf major < 18446744073709551616 →
    (NuGetAccepted (major ++ ['.', '*']) →
      (NuGet.satisfies v (major ++ ['.', '*']) = true ↔
        (NuGet.parse v).pre = [] ∧ (NuGet.parse v).major = natOf major)) ∧
    (natOf (major ++ ['0']) < 18446744073709551616 → NuGetAccepted (major ++ ['*']) →
      (NuGet.satisfies v (major ++ ['*']) = true ↔
        NuGet.compareVersions v (major ++ ['0']) ≠ .lt))

/-- Every premise of the two documented-meaning statements holds for `1.0`, `2.0` and `6`. -/
theorem nugetDocumented_witness :
    ∃ a b major : Str, isPlain a = true ∧ isPlain b = true ∧ NuGet.compareVersions a b = .lt ∧
      isNumeric major = true ∧ natOf (major ++ ['0']) < 18446744073709551616 ∧
      NuGetAccepted a ∧ NuGetAccepted (pinText a) ∧ NuGetAccepted (minimumText true a) ∧
      NuGetAccepted (maximumText true b) ∧ NuGetAccepted (betweenText true false a b) ∧
      NuGetAccepted (major ++ ['.', '*']) ∧ NuGetAccepted (major ++ ['*']) :=
  ⟨['1', '.', '0'], ['2', '.', '0'], ['6'], by unfold NuGetAccepted; decide⟩

end Deps.Spec
