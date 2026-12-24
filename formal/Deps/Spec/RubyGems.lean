import Deps.Model.RubyGems
import Deps.Spec.Order

/-!
# RubyGems statements (VORD-001, VORD-003)
-/

namespace Deps.Spec

open Deps.Model

/-- VORD-001: the RubyGems order is a total preorder on all strings. -/
def rubygemsTotalPreorder : Prop :=
  IsTotalPreorder RubyGems.compareVersions

/-- The set one constraint denotes. `~>` bounds the release of `v`, so it is not an interval of
the version order. -/
def InClause (v : Str) : RubyGems.Clause → Prop
  | .pessimistic r => RubyGems.compareVersions v r ≠ .lt ∧
      ∃ ceiling, RubyGems.bump r = some ceiling ∧
        RubyGems.compareVersions (RubyGems.join (RubyGems.releaseTokens v)) ceiling = .lt
  | .ge r => RubyGems.compareVersions v r ≠ .lt
  | .gt r => RubyGems.compareVersions v r = .gt
  | .le r => RubyGems.compareVersions v r ≠ .gt
  | .lt r => RubyGems.compareVersions v r = .lt
  | .ne r => RubyGems.compareVersions v r ≠ .eq
  | .eq r => RubyGems.compareVersions v r = .eq

/-- The premise of VORD-003: recognised and within the length cap. -/
def RubyGemsAccepted (r : Str) : Prop :=
  RubyGems.recognised r = true ∧ isBounded r = true

/-- VORD-003: all four questions are membership in the intersection of the constraints. -/
def rubygemsDenotation : Prop :=
  ∀ r : Str, RubyGemsAccepted r →
    ∃ clauses, RubyGems.clauses r = some clauses ∧ ∀ v : Str,
      let denoted := ∀ clause ∈ clauses, InClause v clause
      (RubyGems.satisfies v r = true ↔ denoted) ∧
      (RubyGems.compiledMatches v r = some true ↔ denoted) ∧
      (RubyGems.compiledMatches v r).isSome = true ∧
      (RubyGems.alreadyResolvesTo v r = true ↔ denoted) ∧
      (RubyGems.upToDate r v = true ↔ denoted)

/-- VORD-003 is not vacuous: `~> 1.2` admits `1.3` and rejects `2.0`. -/
theorem rubygems_witness :
    ∃ r v w : Str, RubyGemsAccepted r ∧
      RubyGems.satisfies v r = true ∧ RubyGems.satisfies w r = false :=
  ⟨['~', '>', ' ', '1', '.', '2'], ['1', '.', '3'], ['2', '.', '0'],
    by unfold RubyGemsAccepted; decide, by decide, by decide⟩

/-- VORD-003, `version_explicitly_excluded_by_requirement`: `v` is excluded exactly when a `!=`
constraint names it, and an excluded version is not admitted. -/
def rubygemsExclusion : Prop :=
  ∀ r : Str, RubyGemsAccepted r →
    ∃ clauses, RubyGems.clauses r = some clauses ∧ ∀ v : Str,
      (RubyGems.explicitlyExcluded v r = true ↔
        ∃ bound, RubyGems.Clause.ne bound ∈ clauses ∧ RubyGems.compareVersions v bound = .eq) ∧
      (RubyGems.explicitlyExcluded v r = true → RubyGems.satisfies v r = false)

/-- A version operand without surrounding whitespace. -/
def IsOperand (a : Str) : Prop :=
  RubyGems.isValidVersion a = true ∧ trim a = a

/-- `requirement` is accepted and `v` satisfies it exactly when `meaning` holds. -/
def Means (v requirement : Str) (meaning : Prop) : Prop :=
  RubyGemsAccepted requirement → (RubyGems.satisfies v requirement = true ↔ meaning)

/-- VORD-003, the operators of `Gem::Requirement` and their conjunction in a list. Stated on the
text, without the model's requirement parser, for text that is recognised and bounded. -/
def rubygemsDocumentedOperators : Prop :=
  ∀ v a b : Str, IsOperand a → IsOperand b →
    let cmp := RubyGems.compareVersions v a
    Means v a (cmp = .eq) ∧
    Means v (['=', ' '] ++ a) (cmp = .eq) ∧
    Means v (['!', '=', ' '] ++ a) (cmp ≠ .eq) ∧
    Means v (['>', ' '] ++ a) (cmp = .gt) ∧
    Means v (['<', ' '] ++ a) (cmp = .lt) ∧
    Means v (['>', '=', ' '] ++ a) (cmp ≠ .lt) ∧
    Means v (['<', '=', ' '] ++ a) (cmp ≠ .gt) ∧
    Means v (['>', '=', ' '] ++ a ++ [',', ' ', '<', ' '] ++ b)
      (cmp ≠ .lt ∧ RubyGems.compareVersions v b = .lt)

/-- `Gem::Version#release`: the segments before the first letters. -/
def releaseOf (v : Str) : Str :=
  RubyGems.join (RubyGems.releaseTokens v)

/-- `v` is at least `floor` and its release is below `ceiling`. -/
def InPessimistic (v floor ceiling : Str) : Prop :=
  RubyGems.compareVersions v floor ≠ .lt ∧
    RubyGems.compareVersions (releaseOf v) ceiling = .lt

/-- VORD-003, `~>` after `Gem::Version`: `~> 1.0` is `>= 1.0, < 2`, and the ceiling drops the
last segment and adds one to the one before it (`5.3.1` gives `5.4`). Here `n` is any digit
string with the incremented value. For text that is recognised and bounded. -/
def rubygemsDocumentedPessimistic : Prop :=
  ∀ v a b c n : Str, isNumeric a = true → isNumeric b = true → isNumeric c = true →
    isNumeric n = true →
    let arrow : Str := ['~', '>', ' ']
    (natOf n = natOf a + 1 →
      Means v (arrow ++ a) (InPessimistic v a n) ∧
      Means v (arrow ++ a ++ '.' :: b) (InPessimistic v (a ++ '.' :: b) n)) ∧
    (natOf n = natOf b + 1 →
      Means v (arrow ++ a ++ '.' :: b ++ '.' :: c)
        (InPessimistic v (a ++ '.' :: b ++ '.' :: c) (a ++ '.' :: n)))

/-- Every premise of the two documented-meaning statements holds for `1` and `2`. -/
theorem rubygemsDocumented_witness :
    ∃ a b n : Str, IsOperand a ∧ IsOperand b ∧ isNumeric a = true ∧ isNumeric b = true ∧
      isNumeric n = true ∧ natOf n = natOf a + 1 ∧ natOf n = natOf b + 1 ∧
      RubyGemsAccepted a ∧ RubyGemsAccepted (['=', ' '] ++ a) ∧
      RubyGemsAccepted (['!', '=', ' '] ++ a) ∧ RubyGemsAccepted (['>', ' '] ++ a) ∧
      RubyGemsAccepted (['<', ' '] ++ a) ∧ RubyGemsAccepted (['>', '=', ' '] ++ a) ∧
      RubyGemsAccepted (['<', '=', ' '] ++ a) ∧
      RubyGemsAccepted (['>', '=', ' '] ++ a ++ [',', ' ', '<', ' '] ++ b) ∧
      RubyGemsAccepted (['~', '>', ' '] ++ a) ∧
      RubyGemsAccepted (['~', '>', ' '] ++ a ++ '.' :: b) ∧
      RubyGemsAccepted (['~', '>', ' '] ++ a ++ '.' :: b ++ '.' :: a) :=
  ⟨['1'], ['1'], ['2'], by unfold IsOperand RubyGemsAccepted; decide⟩

/-- The premise of `rubygemsExclusion` is reachable with an excluded version. -/
theorem rubygemsExclusion_witness :
    ∃ r v : Str, RubyGemsAccepted r ∧ RubyGems.explicitlyExcluded v r = true :=
  ⟨['!', '=', ' ', '1'], ['1', '.', '0'], by unfold RubyGemsAccepted; decide, by decide⟩

end Deps.Spec
