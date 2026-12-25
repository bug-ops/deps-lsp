import Deps.Model.Gradle
import Deps.Spec.Maven

/-!
# Gradle statements (VORD-008)

The order statements are about `try_compare_versions`. The requirement statements are about
recognised, bounded text; bounds are compared as Maven's range comparator compares them.
-/

namespace Deps.Spec

open Deps.Model

/-- `x` is a shorter list than `y` and `y` starts with it. -/
def ProperPrefix (x y : List Nat) : Prop :=
  x <+: y ∧ x ≠ y

/-- At the first position where the two differ, `x` holds the smaller number. -/
def BelowAtFirstDifference (x y : List Nat) : Prop :=
  ∃ (shared : List Nat) (m n : Nat) (xs ys : List Nat),
    x = shared ++ m :: xs ∧ y = shared ++ n :: ys ∧ m < n

/-- VORD-008: two parsed versions are ordered by their first differing number, are equal when
they hold the same numbers, and are unordered exactly when the numbers of one are a proper
prefix of the numbers of the other. A version that does not parse is never ordered. -/
def gradleNumericOrder : Prop :=
  ∀ a b : Str,
    (Gradle.numericSegments a = none ∨ Gradle.numericSegments b = none →
      Gradle.tryCompare a b = none) ∧
    ∀ x y : List Nat, Gradle.numericSegments a = some x → Gradle.numericSegments b = some y →
      (Gradle.tryCompare a b = some .eq ↔ x = y) ∧
      (Gradle.tryCompare a b = some .lt ↔ BelowAtFirstDifference x y) ∧
      (Gradle.tryCompare a b = some .gt ↔ BelowAtFirstDifference y x) ∧
      (Gradle.tryCompare a b = none ↔ ProperPrefix x y ∨ ProperPrefix y x)

/-- VORD-008: the order is a strict partial order. A parsed version equals itself, swapping the
arguments swaps the answer, equal versions compare alike with every third one, and "below" is
transitive. -/
def gradleStrictPartialOrder : Prop :=
  ∀ a b c : Str,
    ((Gradle.numericSegments a).isSome = true → Gradle.tryCompare a a = some .eq) ∧
    Gradle.tryCompare a b = (Gradle.tryCompare b a).map Ordering.swap ∧
    (Gradle.tryCompare a b = some .eq → Gradle.tryCompare a c = Gradle.tryCompare b c) ∧
    (Gradle.tryCompare a b = some .lt → Gradle.tryCompare b c = some .lt →
      Gradle.tryCompare a c = some .lt)

/-- The premise of the requirement statements: recognised and within the length cap. -/
def GradleAccepted (r : Str) : Prop :=
  Gradle.recognised r = true ∧ isBounded r = true

/-- A prefix without its trailing dots. -/
def withoutTrailingDots (p : Str) : Str :=
  (p.reverse.dropWhile (· == '.')).reverse

/-- A `strictly` part that every version satisfies: empty (`!!x`), `latest`, `latest.*` or a
`-SNAPSHOT` pin. -/
def GradleAdmitsAll (s : Str) : Prop :=
  s = [] ∨ s = ['l', 'a', 't', 'e', 's', 't'] ∨ ['l', 'a', 't', 'e', 's', 't', '.'] <+: s ∨
    ['-', 'S', 'N', 'A', 'P', 'S', 'H', 'O', 'T'] <:+ s

/-- VORD-008: what `satisfies` and the matcher answer, by the shape of the `strictly` part `s`.
The shapes are tried in this order: admits everything; `prefix+`; a leading bracket, where an
interval denotes its set and anything else (a union) satisfies nothing and has no matcher; and
otherwise a literal match. `s` is not trimmed when the text has no `!!`. -/
def gradleDenotation : Prop :=
  ∀ r : Str, GradleAccepted r →
    let s := Gradle.stripStrict r
    (GradleAdmitsAll s →
      ∀ v, Gradle.satisfies v r = true ∧ Gradle.compiledMatches v r = some true) ∧
    (¬GradleAdmitsAll s →
      (∀ p, s = p ++ ['+'] → ∀ v,
        (Gradle.satisfies v r = true ↔ v = withoutTrailingDots p ∨ p <+: v) ∧
          Gradle.compiledMatches v r = some (Gradle.satisfies v r)) ∧
      (s.getLast? ≠ some '+' → Gradle.isBracketed s = true →
        (∀ range, Gradle.parseRange s = some range → ∀ v,
          (Gradle.satisfies v r = true ↔ InRange Maven.compareForRange v range) ∧
            Gradle.compiledMatches v r = some (Gradle.satisfies v r)) ∧
        (Gradle.parseRange s = none → ∀ v,
          Gradle.satisfies v r = false ∧ Gradle.compiledMatches v r = none)) ∧
      (s.getLast? ≠ some '+' → Gradle.isBracketed s = false → ∀ v,
        (Gradle.satisfies v r = true ↔ v = s) ∧
          Gradle.compiledMatches v r = some (Gradle.satisfies v r)))

/-- VORD-008: in `{strictly}!!{preferred}` only the `strictly` part counts. -/
def gradleStrictIgnoresPreferred : Prop :=
  ∀ v strictly preferred : Str, '!' ∉ strictly → '$' ∉ strictly → '$' ∉ preferred →
    (∀ c, strictly.getLast? = some c → isSpace c = false) →
      let r := strictly ++ '!' :: '!' :: preferred
      Gradle.satisfies v r = Gradle.satisfies v strictly ∧
        Gradle.compiledMatches v r = Gradle.compiledMatches v strictly

/-- The characters that open an interval, Gradle's reversed `]` included. -/
def gradleOpeners : List Char :=
  ['[', '(', ']']

/-- The characters that close an interval, Gradle's reversed `[` included. -/
def gradleClosers : List Char :=
  [']', ')', '[']

/-- VORD-008: a union of intervals satisfies nothing and has no matcher. -/
def gradleUnionSatisfiesNothing : Prop :=
  ∀ (o c o' c' : Char) (body body' v : Str),
    o ∈ gradleOpeners → c ∈ gradleClosers → o' ∈ gradleOpeners → c' ∈ gradleClosers →
      (∀ x ∈ body ++ body', x ≠ '!' ∧ x ≠ '$') →
        let r := o :: body ++ c :: ',' :: o' :: body' ++ [c']
        Gradle.satisfies v r = false ∧ Gradle.compiledMatches v r = none

/-- `]a,b[`. -/
def reversedText (a b : Str) : Str :=
  ']' :: a ++ ',' :: b ++ ['[']

/-- `a.+`. -/
def dynamicText (a : Str) : Str :=
  a ++ ['.', '+']

/-- `a!!`. -/
def strictText (a : Str) : Str :=
  a ++ ['!', '!']

/-- VORD-008, the meaning of requirement text after "Declaring dependency versions" and "Rich
versions" of the Gradle user guide: `[a,b]`, `[a,b)`, `]a,b[`, `a.+` and `a!!`, with "below"
read as Maven's range comparator. An exclusive upper bound is stated only for versions that do
not start with it (and for the bound itself), `a.+` only for versions other than `a`, and `a!!`
only when `a` is neither a `-SNAPSHOT` pin nor a `latest.` selector. -/
def gradleDocumentedForms : Prop :=
  ∀ v a b : Str, isPlain a = true → isPlain b = true →
    (Maven.compareForRange a b = .lt → GradleAccepted (betweenText true true a b) →
      (Gradle.satisfies v (betweenText true true a b) = true ↔
        NotBelow Maven.compareForRange true v a ∧ NotAbove Maven.compareForRange true v b)) ∧
    (Maven.compareForRange a b = .lt → GradleAccepted (betweenText true false a b) →
      Gradle.satisfies b (betweenText true false a b) = false ∧
        (¬b <+: v →
          (Gradle.satisfies v (betweenText true false a b) = true ↔
            NotBelow Maven.compareForRange true v a ∧
              NotAbove Maven.compareForRange false v b))) ∧
    (Maven.compareForRange a b = .lt → GradleAccepted (reversedText a b) →
      Gradle.satisfies b (reversedText a b) = false ∧
        (¬b <+: v →
          (Gradle.satisfies v (reversedText a b) = true ↔
            NotBelow Maven.compareForRange false v a ∧
              NotAbove Maven.compareForRange false v b))) ∧
    (a.getLast? ≠ some '.' → GradleAccepted (dynamicText a) → v ≠ a →
      (Gradle.satisfies v (dynamicText a) = true ↔ a ++ ['.'] <+: v)) ∧
    (¬['-', 'S', 'N', 'A', 'P', 'S', 'H', 'O', 'T'] <:+ a →
      ¬['l', 'a', 't', 'e', 's', 't', '.'] <+: a → GradleAccepted (strictText a) →
        (Gradle.satisfies v (strictText a) = true ↔ v = a))

/-- The order statements are not vacuous: a chain, an equal pair, an unordered pair and a
version that does not parse. -/
theorem gradleOrder_witness :
    Gradle.tryCompare ['1', '.', '9'] ['1', '.', '1', '0'] = some .lt ∧
      Gradle.tryCompare ['1', '.', '1', '0'] ['2'] = some .lt ∧
      Gradle.tryCompare ['1', '.', '0', '2'] ['1', '.', '2'] = some .eq ∧
      Gradle.tryCompare ['1', '.', '0'] ['1', '.', '0', '.', '0'] = none ∧
      (Gradle.numericSegments ['1', '.', '0']).isSome = true ∧
      (Gradle.numericSegments ['1', '.', '0', '.', '0']).isSome = true ∧
      Gradle.numericSegments ['1', '-', 'r', 'c'] = none := by
  decide

/-- `gradleDenotation` is not vacuous: accepted text of every shape, with a member and a
non-member where the shape has both. -/
theorem gradleDenotation_witness :
    (GradleAccepted ['!', '!', '1'] ∧ Gradle.stripStrict ['!', '!', '1'] = []) ∧
    (GradleAccepted ['1', '.', '+'] ∧
      Gradle.satisfies ['1', '.', '5'] ['1', '.', '+'] = true ∧
      Gradle.satisfies ['2'] ['1', '.', '+'] = false) ∧
    (GradleAccepted ['[', '1', ',', '2', ')'] ∧
      Gradle.satisfies ['1', '.', '5'] ['[', '1', ',', '2', ')'] = true ∧
      Gradle.satisfies ['2'] ['[', '1', ',', '2', ')'] = false) ∧
    (GradleAccepted ['[', '1', ']', ',', '[', '2', ']'] ∧
      Gradle.parseRange ['[', '1', ']', ',', '[', '2', ']'] = none) ∧
    (GradleAccepted ['1', '.', '0'] ∧
      Gradle.satisfies ['1', '.', '0'] ['1', '.', '0'] = true ∧
      Gradle.satisfies ['1'] ['1', '.', '0'] = false) := by
  unfold GradleAccepted
  decide

/-- The premises of `gradleStrictIgnoresPreferred` hold for `[1,2[!!1.5`. -/
theorem gradleStrict_witness :
    '!' ∉ ['[', '1', ',', '2', '['] ∧ '$' ∉ ['[', '1', ',', '2', '['] ∧ '$' ∉ ['1', '.', '5'] ∧
      (∀ c, ['[', '1', ',', '2', '['].getLast? = some c → isSpace c = false) ∧
      Gradle.satisfies ['1', '.', '7'] ['[', '1', ',', '2', '[', '!', '!', '1', '.', '5'] =
        true := by
  refine ⟨by decide, by decide, by decide, ?_, by decide⟩
  intro c h
  cases Option.some.inj h
  decide

/-- The premises of `gradleUnionSatisfiesNothing` hold for `[1],[2]`. -/
theorem gradleUnion_witness :
    '[' ∈ gradleOpeners ∧ ']' ∈ gradleClosers ∧
      (∀ x ∈ (['1'] ++ ['2'] : Str), x ≠ '!' ∧ x ≠ '$') := by
  unfold gradleOpeners gradleClosers
  decide

/-- Every premise of `gradleDocumentedForms` holds for `1.0` and `2.0`. -/
theorem gradleDocumented_witness :
    ∃ a b : Str, isPlain a = true ∧ isPlain b = true ∧ Maven.compareForRange a b = .lt ∧
      GradleAccepted (betweenText true true a b) ∧
      GradleAccepted (betweenText true false a b) ∧ GradleAccepted (reversedText a b) ∧
      a.getLast? ≠ some '.' ∧ GradleAccepted (dynamicText a) ∧
      ¬['-', 'S', 'N', 'A', 'P', 'S', 'H', 'O', 'T'] <:+ a ∧
      ¬['l', 'a', 't', 'e', 's', 't', '.'] <+: a ∧ GradleAccepted (strictText a) ∧
      ¬b <+: a :=
  ⟨['1', '.', '0'], ['2', '.', '0'], by unfold GradleAccepted; decide⟩

end Deps.Spec
