import Deps.Model.Heuristic

/-!
# The shared up-to-date heuristic (VORD-006 to VORD-011)

Each statement holds for every `satisfies`, so it holds for every ecosystem that takes the
heuristic.
-/

namespace Deps.Spec

open Deps.Model Deps.Model.Heuristic

/-- A requirement without `^` is up to date exactly when `latest` satisfies it. -/
def heuristicWithoutCaret : Prop :=
  ∀ (satisfies : Str → Str → Bool) (requirement latest : Str), '^' ∉ requirement →
    upToDate satisfies requirement latest = satisfies latest requirement

/-- `latest` satisfying the requirement is enough, unless the requirement starts with `^`. -/
def heuristicSatisfiedIsUpToDate : Prop :=
  ∀ (satisfies : Str → Str → Bool) (requirement latest : Str), requirement.head? ≠ some '^' →
    satisfies latest requirement = true → upToDate satisfies requirement latest = true

/-- The text `M.m.p`. -/
def dotted (M m p : Str) : Str :=
  M ++ '.' :: m ++ '.' :: p

/-- A numeric component that can still be incremented as a `u64`. -/
def IsComponent (s : Str) : Prop :=
  isNumeric s = true ∧ natOf s + 1 < 18446744073709551616

/-- What may precede a version: nothing, `v` or `V`. -/
def IsVPrefix (s : Str) : Prop :=
  s = [] ∨ s = ['v'] ∨ s = ['V']

/-- `^M.m.p` checks the npm upper bound alone, whatever `satisfies` answers: the majors are the
same text, and then a `0` major bounds the minor, and `0.0` bounds the patch. A leading `v` or
`V` on either side changes nothing. -/
def heuristicCaretChecksUpperBound : Prop :=
  ∀ (satisfies : Str → Str → Bool) (u w M m p n q : Str), IsVPrefix u → IsVPrefix w →
    IsComponent M → IsComponent m → IsComponent p → IsComponent n → IsComponent q →
      (upToDate satisfies ('^' :: (u ++ dotted M m p)) (w ++ dotted M n q) = true ↔
        0 < natOf M ∨ (0 < natOf m ∧ natOf n ≤ natOf m) ∨
          (natOf m = 0 ∧ natOf n = 0 ∧ natOf q ≤ natOf p))

/-- A caret requirement with another major text is outdated, even if `satisfies` accepts it. -/
def heuristicCaretOtherMajor : Prop :=
  ∀ (satisfies : Str → Str → Bool) (u w M m p N n q : Str), IsVPrefix u → IsVPrefix w →
    IsComponent M → IsComponent m → IsComponent p → IsComponent N → IsComponent n →
      IsComponent q → M ≠ N →
        upToDate satisfies ('^' :: (u ++ dotted M m p)) (w ++ dotted N n q) = false

/-- The heuristic statements are not vacuous. -/
theorem heuristic_witness :
    IsComponent ['1'] ∧ IsComponent ['0'] ∧ IsVPrefix ['v'] ∧ '^' ∉ ['1'] ∧
      upToDate (fun _ _ => false) ('^' :: dotted ['1'] ['5'] ['0']) (dotted ['1'] ['4'] ['9'])
        = true ∧
      upToDate (fun _ _ => true) ('^' :: dotted ['0'] ['0'] ['3']) (dotted ['0'] ['0'] ['9'])
        = false ∧
      upToDate (fun _ _ => false) ('^' :: dotted ['8'] ['0'] ['0'])
        ('v' :: dotted ['8'] ['2'] ['2']) = true := by
  unfold IsComponent IsVPrefix
  decide

end Deps.Spec
