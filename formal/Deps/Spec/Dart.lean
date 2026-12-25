import Deps.Model.Dart
import Deps.Spec.Order

/-!
# Dart statements (VORD-009)
-/

namespace Deps.Spec

open Deps.Model

/-- VORD-009: the Dart order is a total preorder on all strings. -/
def dartTotalPreorder : Prop :=
  IsTotalPreorder Dart.compareVersions

/-- The premise of the requirement statements: recognised and within the length cap. -/
def DartAccepted (r : Str) : Prop :=
  Dart.recognised r = true ∧ isBounded r = true

/-- The clauses of a text whose spaces after `<`, `>` and `=` are already removed: an ASCII space
left in it makes every whitespace character a separator; without one the whole text is one
clause. -/
def dartClauses (text : Str) : List Str :=
  if text.contains ' ' then Dart.splitWhitespace text else [text]

/-- The numbers of `v` are in the caret series of `floor`: the same major, or for major `0` the
same minor. A side without any number is in no series. -/
def DartSameSeries : List Nat → List Nat → Prop
  | major :: rest, floorMajor :: floorRest =>
    if floorMajor = 0 then major = 0 ∧ rest.headD 0 = floorRest.headD 0 else major = floorMajor
  | _, _ => False

/-- The set one clause denotes: `^`, `>=`, `>`, `<=`, `<`, else the version itself. An operand is
read as written, so `^` alone, which a space after the caret leaves, admits nothing. -/
def DartInClause (v : Str) : Str → Prop
  | '^' :: floor => Dart.compareVersions v floor ≠ .lt ∧
      DartSameSeries (Dart.caretParts v) (Dart.caretParts floor)
  | '>' :: '=' :: a => Dart.compareVersions v a ≠ .lt
  | '>' :: a => Dart.compareVersions v a = .gt
  | '<' :: '=' :: a => Dart.compareVersions v a ≠ .gt
  | '<' :: a => Dart.compareVersions v a = .lt
  | a => Dart.compareVersions v a = .eq

/-- VORD-009: `any` admits every version, any other accepted text the intersection of its
clauses, and the compiled matcher gives the same answer. -/
def dartDenotation : Prop :=
  ∀ r : Str, DartAccepted r → ∀ v : Str,
    (Dart.satisfies v r = true ↔
      trim r = ['a', 'n', 'y'] ∨ ∀ clause ∈ dartClauses (Dart.normalize r), DartInClause v clause) ∧
    Dart.compiledMatches v r = some (Dart.satisfies v r)

/-- A version operand: a digit, then letters, digits, `.`, `-`, `_` and `+`. -/
def IsDartOperand (a : Str) : Prop :=
  a.head?.any Char.isDigit = true ∧
    a.all (fun c => c.isAlphanum || c == '.' || c == '-' || c == '_' || c == '+') = true

/-- `v` is a pre-release of the release `b`, which `pub_semver` keeps out of `<b`. -/
def IsDartPreReleaseOf (v b : Str) : Prop :=
  (Dart.parse v).pre ≠ none ∧ (Dart.parse b).pre = none ∧
    padCmp compare 0 (Dart.parse v).core (Dart.parse b).core = .eq

/-- `requirement` is accepted and `v` satisfies it exactly when `meaning` holds. -/
def DartMeans (v requirement : Str) (meaning : Prop) : Prop :=
  DartAccepted requirement → (Dart.satisfies v requirement = true ↔ meaning)

/-- The comparators of pub version constraints, `>=a <b` and `any`. Stated on the
text, without the model's requirement parser, for text that is recognised and bounded. `<b` is
not covered for a pre-release of `b`. -/
def dartDocumentedComparators : Prop :=
  ∀ v a b : Str, IsDartOperand a → IsDartOperand b →
    let cmp := Dart.compareVersions v a
    DartMeans v a (cmp = .eq) ∧
    DartMeans v (['>'] ++ a) (cmp = .gt) ∧
    DartMeans v (['>', '='] ++ a) (cmp ≠ .lt) ∧
    DartMeans v (['<', '='] ++ a) (cmp ≠ .gt) ∧
    DartMeans v ['a', 'n', 'y'] True ∧
    (¬ IsDartPreReleaseOf v a → DartMeans v (['<'] ++ a) (cmp = .lt)) ∧
    (¬ IsDartPreReleaseOf v b →
      DartMeans v (['>', '='] ++ a ++ [' ', '<'] ++ b)
        (cmp ≠ .lt ∧ Dart.compareVersions v b = .lt))

/-- `^a.b.c`: at least `a.b.c` and below the next breaking version, which is the next
major, or the next minor when `a` is `0`. For a candidate `x.y.…` whose first two numbers, like
those of the floor, are below `2^64`, and for text that is recognised and bounded. -/
def dartDocumentedCaret : Prop :=
  ∀ a b c x y rest : Str, isNumeric a = true → isNumeric b = true → isNumeric c = true →
    isNumeric x = true → isNumeric y = true →
    natOf a < 18446744073709551616 → natOf b < 18446744073709551616 →
    natOf x < 18446744073709551616 → natOf y < 18446744073709551616 →
    let floor := a ++ '.' :: b ++ '.' :: c
    let v := x ++ '.' :: y ++ '.' :: rest
    DartMeans v ('^' :: floor)
      (Dart.compareVersions v floor ≠ .lt ∧
        if natOf a = 0 then natOf x = 0 ∧ natOf y = natOf b else natOf x = natOf a)

/-- VORD-009: accepted text of the documented forms means what `pub_semver` documents. -/
def dartDocumentedForms : Prop :=
  dartDocumentedComparators ∧ dartDocumentedCaret

/-- VORD-009 is not vacuous: `>=1.0.0 <2.0.0` admits `1.5.0` and rejects `2.0.0`. -/
theorem dart_witness :
    ∃ r v w : Str, DartAccepted r ∧
      Dart.satisfies v r = true ∧ Dart.satisfies w r = false :=
  ⟨['>', '=', '1', '.', '0', '.', '0', ' ', '<', '2', '.', '0', '.', '0'],
    ['1', '.', '5', '.', '0'], ['2', '.', '0', '.', '0'],
    by unfold DartAccepted; decide, by decide, by decide⟩

/-- Every premise of `dartDocumentedComparators` holds for `1.0.0`, `2.0.0` and `1.5.0`. -/
theorem dartDocumented_witness :
    ∃ v a b : Str, IsDartOperand a ∧ IsDartOperand b ∧
      ¬ IsDartPreReleaseOf v a ∧ ¬ IsDartPreReleaseOf v b ∧
      DartAccepted a ∧ DartAccepted (['>'] ++ a) ∧ DartAccepted (['>', '='] ++ a) ∧
      DartAccepted (['<', '='] ++ a) ∧ DartAccepted ['a', 'n', 'y'] ∧ DartAccepted (['<'] ++ a) ∧
      DartAccepted (['>', '='] ++ a ++ [' ', '<'] ++ b) :=
  ⟨['1', '.', '5', '.', '0'], ['1', '.', '0', '.', '0'], ['2', '.', '0', '.', '0'],
    by unfold IsDartOperand IsDartPreReleaseOf DartAccepted; decide⟩

/-- Every premise of `dartDocumentedCaret` holds for `^1.0.0` and `1.5.0`. -/
theorem dartDocumentedCaret_witness :
    ∃ a b c x y : Str, isNumeric a = true ∧ isNumeric b = true ∧ isNumeric c = true ∧
      isNumeric x = true ∧ isNumeric y = true ∧
      natOf a < 18446744073709551616 ∧ natOf b < 18446744073709551616 ∧
      natOf x < 18446744073709551616 ∧ natOf y < 18446744073709551616 ∧
      DartAccepted ('^' :: (a ++ '.' :: b ++ '.' :: c)) :=
  ⟨['1'], ['0'], ['0'], ['1'], ['5'], by unfold DartAccepted; decide⟩

end Deps.Spec
