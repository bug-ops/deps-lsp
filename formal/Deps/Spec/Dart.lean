import Deps.Model.Dart
import Deps.Spec.Order
import Deps.Spec.Heuristic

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

/-- The clauses of a text whose spaces after `<`, `>`, `=` and `^` are already removed: every
whitespace character separates. -/
def dartClauses (text : Str) : List Str :=
  Dart.splitWhitespace text

/-- `v` is a pre-release of the release `b`, which `pub_semver` keeps out of `<b`: `b` has no
pre-release and no build metadata. -/
def IsDartPreReleaseOf (v b : Str) : Prop :=
  (Dart.parse v).pre ≠ none ∧ (Dart.parse b).pre = none ∧ '+' ∉ b ∧
    padCmp compare 0 (Dart.parse v).core (Dart.parse b).core = .eq

/-- `a` is a pre-release with the release numbers of `b`. -/
def DartPreReleaseAt (a b : Str) : Prop :=
  (Dart.parse a).pre ≠ none ∧ padCmp compare 0 (Dart.parse a).core (Dart.parse b).core = .eq

/-- Some clause that is not a lower bound puts the upper bound below `b`. -/
def DartTighterMaximum (clauses : List Str) (b : Str) : Prop :=
  ∃ clause ∈ clauses, clause.head? ≠ some '>' ∧
    Dart.compareVersions (clause.dropWhile fun c => c == '<' || c == '=') b = .lt

/-- Some clause that is not an upper bound puts the lower bound on a pre-release of `b`. -/
def DartPreReleaseFloor (clauses : List Str) (b : Str) : Prop :=
  ∃ clause ∈ clauses, clause.head? ≠ some '<' ∧
    DartPreReleaseAt (clause.dropWhile fun c => c == '>' || c == '=') b

/-- The numbers of `v` are in the caret series of `floor`: the same major, or for major `0` the
same minor. A side without any number is in no series. -/
def DartSameSeries : List Nat → List Nat → Prop
  | major :: rest, floorMajor :: floorRest =>
    if floorMajor = 0 then major = 0 ∧ rest.headD 0 = floorRest.headD 0 else major = floorMajor
  | _, _ => False

/-- The set one clause of `clauses` denotes: `^`, `>=`, `>`, `<=`, `<`, else the version
itself. `<a` also excludes the pre-releases of `a`, unless the lower bound of the conjunction is
one of them or another clause puts the upper bound below `a`. -/
def DartInClause (v : Str) (clauses : List Str) : Str → Prop
  | '^' :: floor => Dart.compareVersions v floor ≠ .lt ∧
      DartSameSeries (Dart.caretParts v) (Dart.caretParts floor)
  | '>' :: '=' :: a => Dart.compareVersions v a ≠ .lt
  | '>' :: a => Dart.compareVersions v a = .gt
  | '<' :: '=' :: a => Dart.compareVersions v a ≠ .gt
  | '<' :: a => Dart.compareVersions v a = .lt ∧
      ¬(IsDartPreReleaseOf v a ∧ ¬DartPreReleaseFloor clauses a ∧ ¬DartTighterMaximum clauses a)
  | a => Dart.compareVersions v a = .eq

/-- VORD-009: `any` admits every version, any other accepted text the intersection of its
clauses, and the compiled matcher gives the same answer. -/
def dartDenotation : Prop :=
  ∀ r : Str, DartAccepted r → ∀ v : Str,
    (Dart.satisfies v r = true ↔
      trim r = ['a', 'n', 'y'] ∨
        ∀ clause ∈ dartClauses (Dart.normalize r),
          DartInClause v (dartClauses (Dart.normalize r)) clause) ∧
    Dart.compiledMatches v r = some (Dart.satisfies v r)

/-- VORD-009: pub accepts `^` only as the whole constraint. Next to any other clause, spaced or
not, the text is not recognised, admits no version and has no matcher. -/
def dartCaretCombined : Prop :=
  ∀ r v : Str, '^' ∈ Dart.normalize r → 2 ≤ (dartClauses (Dart.normalize r)).length →
    Dart.recognised r = false ∧ Dart.satisfies v r = false ∧ Dart.compiledMatches v r = none

/-- The premises of `dartCaretCombined` hold for `^1.0.0<2.0.0`. -/
theorem dartCaretCombined_witness :
    ∃ r : Str, '^' ∈ Dart.normalize r ∧ 2 ≤ (dartClauses (Dart.normalize r)).length :=
  ⟨['^', '1', '.', '0', '.', '0', '<', '2', '.', '0', '.', '0'], by
    unfold dartClauses
    decide⟩

/-- A version operand: a digit, then letters, digits, `.`, `-`, `_` and `+`. -/
def IsDartOperand (a : Str) : Prop :=
  a.head?.any Char.isDigit = true ∧
    a.all (fun c => c.isAlphanum || c == '.' || c == '-' || c == '_' || c == '+') = true

/-- `requirement` is accepted and `v` satisfies it exactly when `meaning` holds. -/
def DartMeans (v requirement : Str) (meaning : Prop) : Prop :=
  DartAccepted requirement → (Dart.satisfies v requirement = true ↔ meaning)

/-- The comparators of pub version constraints, `>=a <b` and `any`. Stated on the
text, without the model's requirement parser, for text that is recognised and bounded. `<b`
excludes the pre-releases of a release `b`, unless the lower bound `a` is one of them. The space
between the two bounds is optional. -/
def dartDocumentedComparators : Prop :=
  ∀ v a b : Str, IsDartOperand a → IsDartOperand b →
    let cmp := Dart.compareVersions v a
    DartMeans v a (cmp = .eq) ∧
    DartMeans v (['>'] ++ a) (cmp = .gt) ∧
    DartMeans v (['>', '='] ++ a) (cmp ≠ .lt) ∧
    DartMeans v (['<', '='] ++ a) (cmp ≠ .gt) ∧
    DartMeans v ['a', 'n', 'y'] True ∧
    DartMeans v (['<'] ++ a) (cmp = .lt ∧ ¬IsDartPreReleaseOf v a) ∧
    let range := cmp ≠ .lt ∧ Dart.compareVersions v b = .lt ∧
      ¬(IsDartPreReleaseOf v b ∧ ¬DartPreReleaseAt a b)
    DartMeans v (['>', '='] ++ a ++ [' ', '<'] ++ b) range ∧
    DartMeans v (['>', '='] ++ a ++ ['<'] ++ b) range

/-- `^a.b.c`, with or without a space after `^`: at least `a.b.c` and below the next breaking
version, which is the next major, or the next minor when `a` is `0`. For a candidate `x.y.…` whose first two numbers, like
those of the floor, are below `2^64`, and for text that is recognised and bounded. -/
def dartDocumentedCaret : Prop :=
  ∀ a b c x y rest : Str, isNumeric a = true → isNumeric b = true → isNumeric c = true →
    isNumeric x = true → isNumeric y = true →
    natOf a < 18446744073709551616 → natOf b < 18446744073709551616 →
    natOf x < 18446744073709551616 → natOf y < 18446744073709551616 →
    let floor := a ++ '.' :: b ++ '.' :: c
    let v := x ++ '.' :: y ++ '.' :: rest
    let meaning := Dart.compareVersions v floor ≠ .lt ∧
      if natOf a = 0 then natOf x = 0 ∧ natOf y = natOf b else natOf x = natOf a
    DartMeans v ('^' :: floor) meaning ∧ DartMeans v ('^' :: ' ' :: floor) meaning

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

/-- Every premise of `dartDocumentedComparators` holds for `1.0.0` and `2.0.0`, and `<2.0.0`
has a pre-release of `2.0.0` to exclude. -/
theorem dartDocumented_witness :
    ∃ v a b : Str, IsDartOperand a ∧ IsDartOperand b ∧ IsDartPreReleaseOf v b ∧
      DartAccepted a ∧ DartAccepted (['>'] ++ a) ∧ DartAccepted (['>', '='] ++ a) ∧
      DartAccepted (['<', '='] ++ a) ∧ DartAccepted ['a', 'n', 'y'] ∧ DartAccepted (['<'] ++ a) ∧
      DartAccepted (['>', '='] ++ a ++ [' ', '<'] ++ b) ∧
      DartAccepted (['>', '='] ++ a ++ ['<'] ++ b) :=
  ⟨['2', '.', '0', '.', '0', '-', 'a'], ['1', '.', '0', '.', '0'], ['2', '.', '0', '.', '0'],
    by unfold IsDartOperand IsDartPreReleaseOf DartAccepted; decide⟩

/-- Every premise of `dartDocumentedCaret` holds for `^1.0.0` and `1.5.0`. -/
theorem dartDocumentedCaret_witness :
    ∃ a b c x y : Str, isNumeric a = true ∧ isNumeric b = true ∧ isNumeric c = true ∧
      isNumeric x = true ∧ isNumeric y = true ∧
      natOf a < 18446744073709551616 ∧ natOf b < 18446744073709551616 ∧
      natOf x < 18446744073709551616 ∧ natOf y < 18446744073709551616 ∧
      DartAccepted ('^' :: (a ++ '.' :: b ++ '.' :: c)) ∧
      DartAccepted ('^' :: ' ' :: (a ++ '.' :: b ++ '.' :: c)) :=
  ⟨['1'], ['0'], ['0'], ['1'], ['5'], by unfold DartAccepted; decide⟩

/-- VORD-009: Dart's up-to-date verdict on `^M.m.p` is pub's caret bound, the next breaking
version: a `0` major is bounded at the next minor, so `^0.0.3` covers `0.0.9`. -/
def dartUpToDate : Prop :=
  ∀ g u w M m p n q : Str,
    (∀ c ∈ g, isSpace c = true) → IsVPrefix u → IsVPrefix w →
    IsComponent M → IsComponent m → IsComponent p → IsComponent n → IsComponent q →
      (Dart.upToDate ('^' :: (g ++ (u ++ dotted M m p))) (w ++ dotted M n q) = true ↔
        CaretBelow .nextBreaking M m p n q)

/-- `dartUpToDate` is not vacuous: `^0.0.3` covers `0.0.9` and not `0.1.0`. -/
theorem dartUpToDate_witness :
    IsComponent ['0'] ∧ IsComponent ['3'] ∧
      Dart.upToDate ('^' :: dotted ['0'] ['0'] ['3']) (dotted ['0'] ['0'] ['9']) = true ∧
      Dart.upToDate ('^' :: dotted ['0'] ['0'] ['3']) (dotted ['0'] ['1'] ['0']) = false := by
  unfold IsComponent
  decide

end Deps.Spec
