import Deps.Model.Composer
import Deps.Spec.Order
import Deps.Spec.Heuristic

/-!
# Composer statements (VORD-006)

The heuristic statements of `Deps.Spec.Heuristic` belong to VORD-006 as well.
-/

namespace Deps.Spec

open Deps.Model

/-- VORD-006: after stripping a leading `v`, the Composer order is a total preorder on all
strings. -/
def composerTotalPreorder : Prop :=
  IsTotalPreorder Composer.compareVersions

/-- The premise of VORD-006: recognised and within the length cap. -/
def ComposerAccepted (r : Str) : Prop :=
  Composer.recognised r = true ∧ isBounded r = true

/-- One recognised constraint: no separator inside it, and not a stability flag alone. -/
def ComposerClause (c : Str) : Prop :=
  Composer.recognised c = true ∧ c.head? ≠ some '@' ∧
    ∀ x ∈ c, isSpace x = false ∧ x ≠ ',' ∧ x ≠ '|'

/-- A clause without a leading `v` and without its `@stability` flag. -/
def composerStem (clause : Str) : Str :=
  (Composer.stripFlag (Composer.stripV clause)).1

/-- The dot segments of a text. -/
def composerSegments (text : Str) : List Str :=
  splitOnP (· == '.') text

/-- The ceiling of `^`: the first non-zero of the first three components, or the last one when
all are zero, plus one. -/
def composerCaretCeiling : List Nat → List Nat
  | [] => []
  | [major] => [major + 1]
  | [major, minor] => if major ≠ 0 then [major + 1] else [0, minor + 1]
  | major :: minor :: patch :: _ =>
    if major ≠ 0 then [major + 1] else if minor ≠ 0 then [0, minor + 1] else [0, 0, patch + 1]

/-- `^bound`: from the bound, at `-dev` when it has no suffix, up to the `-dev` of the ceiling.
A bound that is not numeric, or a ceiling that does not fit `u64`, admits nothing. -/
def ComposerInCaret (v bound : Str) : Prop :=
  let parts := Composer.splitCore bound
  let floor := (parts.2.map Composer.qualifier).getD (.dev, [])
  let key := Composer.versionKey (Composer.stripV v)
  match (composerSegments parts.1).mapM parseU64 with
  | some nums =>
    (∀ n ∈ composerCaretCeiling nums, n < 18446744073709551616) ∧
      Composer.cmpKey key ⟨nums, floor.1, floor.2⟩ ≠ .lt ∧
      Composer.cmpKey key ⟨composerCaretCeiling nums, .dev, []⟩ = .lt
  | none => False

/-- A segment as `~` counts it: what is not a `u64` is `0`. -/
def composerNumber (segment : Str) : Nat :=
  (Heuristic.parseU64Plus segment).getD 0

/-- `~bound`: one segment fixes the first segment; two fix the major and floor the minor; more
fix the first two as written and floor the third. -/
def ComposerInTilde (v bound : Str) : Prop :=
  let x := composerSegments (Composer.stripV v)
  match composerSegments bound with
  | [] => False
  | [major] => x.head? = some major
  | [major, minor] =>
    composerNumber (x.headD []) = composerNumber major ∧
      composerNumber minor ≤ composerNumber (x.getD 1 [])
  | major :: minor :: patch :: _ =>
    x.head? = some major ∧ x[1]? = some minor ∧
      composerNumber patch ≤ composerNumber (x.getD 2 [])

/-- A clause without an operator: a trailing wildcard fixes the text before it, and any other
text is a prefix by segments, with `X.Y.Z.0` read as `X.Y.Z`. -/
def ComposerInPlain (v stem : Str) : Prop :=
  if (composerSegments stem).getLast?.any Heuristic.isWildcard = true then
    List.intercalate ['.']
      ((composerSegments stem).reverse.dropWhile Heuristic.isWildcard).reverse ++ ['.']
        <+: Composer.stripV v
  else
    composerSegments (Composer.trimFourthZero stem) <+:
      composerSegments (Composer.trimFourthZero (Composer.stripV v))

/-- The set one clause denotes, read on its `composerStem`. -/
def ComposerInClause (v : Str) : Str → Prop
  | '^' :: bound => ComposerInCaret v (Composer.stripV bound)
  | '~' :: bound => ComposerInTilde v (Composer.stripV bound)
  | '>' :: '=' :: a => Composer.compareVersions v a ≠ .lt
  | '<' :: '=' :: a => Composer.compareVersions v a ≠ .gt
  | '!' :: '=' :: a => Composer.compareVersions v a ≠ .eq
  | '<' :: '>' :: a => Composer.compareVersions v a ≠ .eq
  | '>' :: a => Composer.compareVersions v a = .gt
  | '<' :: a => Composer.compareVersions v a = .lt
  | '=' :: '=' :: a => Composer.compareVersions v a = .eq
  | '=' :: a => Composer.compareVersions v a = .eq
  | stem =>
    if stem = [] ∨ (composerSegments stem).all Heuristic.isWildcard = true then True
    else ComposerInPlain v stem

/-- VORD-006: what every single constraint means, so that with `composerDenotation` every
canonical requirement has a meaning. -/
def composerClauseDenotation : Prop :=
  ∀ v c : Str, ComposerClause c → isBounded c = true →
    (Composer.satisfies v c = true ↔ ComposerInClause v (composerStem c))

/-- AND groups, joined inside by `and_` and to each other by ` || `. -/
def composerText (and_ : Char) (groups : List (List Str)) : Str :=
  List.intercalate [' ', '|', '|', ' '] (groups.map (List.intercalate [and_]))

/-- VORD-006: a requirement is the OR of its AND groups, each the conjunction of its
constraints, with a space or a comma as AND. For a version with at most one leading `v`. -/
def composerDenotation : Prop :=
  ∀ (and_ : Char) (v : Str) (groups : List (List Str)), and_ = ' ' ∨ and_ = ',' →
    Composer.stripV (Composer.stripV v) = Composer.stripV v → groups ≠ [] →
      (∀ group ∈ groups, group ≠ [] ∧ ∀ c ∈ group, ComposerClause c) →
        isBounded (composerText and_ groups) = true →
          (Composer.satisfies v (composerText and_ groups) = true ↔
            ∃ group ∈ groups, ∀ c ∈ group, Composer.satisfies v c = true)

/-- A `dev-*` or `*-dev` text, or one with an `@dev` flag. -/
def IsComposerDevForm (text : Str) : Prop :=
  ['d', 'e', 'v', '-'] <+: text ∨ ['-', 'd', 'e', 'v'] <:+ text ∨ ['@', 'd', 'e', 'v'] <:+: text

/-- VORD-006: the matcher answers as `satisfies` does, except for a development form, which has
no matcher although `satisfies` may still accept the version. -/
def composerMatcher : Prop :=
  ∀ r v : Str, ComposerAccepted r →
    (IsComposerDevForm (trim r) → Composer.compiledMatches v r = none) ∧
    (¬IsComposerDevForm (trim r) →
      Composer.compiledMatches v r = some (Composer.satisfies v r))

/-- VORD-006: without `|`, an explicitly excluded version is not admitted. With `|` it can be:
a `!=` in any branch excludes, even if another branch admits. -/
def composerExclusion : Prop :=
  (∀ r v : Str, ComposerAccepted r → '|' ∉ r → Composer.explicitlyExcluded v r = true →
    Composer.satisfies v r = false) ∧
  ∃ r v : Str, ComposerAccepted r ∧ Composer.explicitlyExcluded v r = true ∧
    Composer.satisfies v r = true

/-- `clause` is a `!=` or `<>` that names `v`. -/
def ComposerBans (v clause : Str) : Prop :=
  match composerStem clause with
  | '!' :: '=' :: a => Composer.compareVersions v a = .eq
  | '<' :: '>' :: a => Composer.compareVersions v a = .eq
  | _ => False

/-- `v` is above what the comparator admits. -/
def ComposerPast (v : Str) : Str → Prop
  | '<' :: '=' :: a => Composer.compareVersions v a = .gt
  | '<' :: '>' :: _ => False
  | '<' :: a => Composer.compareVersions v a ≠ .lt
  | '=' :: '=' :: a => Composer.compareVersions v a = .gt
  | '=' :: a => Composer.compareVersions v a = .gt
  | _ => False

/-- `v` is below what the comparator admits. -/
def ComposerShort (v : Str) : Str → Prop
  | '>' :: '=' :: a => Composer.compareVersions v a = .lt
  | '>' :: a => Composer.compareVersions v a ≠ .gt
  | '=' :: '=' :: a => Composer.compareVersions v a = .lt
  | '=' :: a => Composer.compareVersions v a = .lt
  | _ => False

/-- One of `>=`, `>`, `<=`, `<`, `=`, `==`, `!=`, `<>`. -/
def IsComposerComparator (clause : Str) : Prop :=
  (composerStem clause).head?.any
    (fun c => c == '>' || c == '<' || c == '=' || c == '!') = true

/-- VORD-006, when a version is explicitly excluded, for a requirement that has a matcher. In
one AND group: exactly when a `!=` names it. In a union of single comparators: when a `!=` names
it, or no branch admits it although one is below it and another above it. -/
def composerExclusionWhen : Prop :=
  (∀ (and_ : Char) (v : Str) (group : List Str), and_ = ' ' ∨ and_ = ',' →
    Composer.stripV (Composer.stripV v) = Composer.stripV v → group ≠ [] →
      (∀ c ∈ group, ComposerClause c) → isBounded (composerText and_ [group]) = true →
        ¬IsComposerDevForm (composerText and_ [group]) →
          (Composer.explicitlyExcluded v (composerText and_ [group]) = true ↔
            ∃ c ∈ group, ComposerBans v c)) ∧
  ∀ (v : Str) (branches : List Str), Composer.stripV (Composer.stripV v) = Composer.stripV v →
    branches ≠ [] → (∀ c ∈ branches, ComposerClause c ∧ IsComposerComparator c) →
      let text := composerText ' ' (branches.map fun c => [c])
      isBounded text = true → ¬IsComposerDevForm text →
        (Composer.explicitlyExcluded v text = true ↔
          (∃ c ∈ branches, ComposerBans v c) ∨
            (∀ c ∈ branches, Composer.satisfies v c = false) ∧
              (∃ c ∈ branches, ComposerPast v (composerStem c)) ∧
              ∃ c ∈ branches, ComposerShort v (composerStem c))

/-- The dotted text of numeric components. -/
def composerRelease (components : List Str) : Str :=
  List.intercalate ['.'] components

/-- At least one component, each below `2^64 - 1`. -/
def IsComposerRelease (components : List Str) : Prop :=
  components ≠ [] ∧ ∀ c ∈ components, IsComponent c

/-- A stable version: the release text, with or without a leading `v`. -/
def IsStableVersion (v : Str) (components : List Str) : Prop :=
  IsComposerRelease components ∧
    (v = composerRelease components ∨ v = 'v' :: composerRelease components)

/-- A number written without leading zeros. -/
def IsCanonicalNumber (s : Str) : Prop :=
  s = ['0'] ∨ s.head? ≠ some '0'

/-- `requirement` is accepted and `v` satisfies it exactly when `meaning` holds. -/
def ComposerMeans (v requirement : Str) (meaning : Prop) : Prop :=
  ComposerAccepted requirement → (Composer.satisfies v requirement = true ↔ meaning)

/-- `floor <= v < ceiling` in the Composer order. -/
def ComposerBetween (v floor ceiling : Str) : Prop :=
  Composer.compareVersions v floor ≠ .lt ∧ Composer.compareVersions v ceiling = .lt

/-- `>`, `<=` and `!=` for every version text. -/
def composerStrictComparators : Prop :=
  ∀ (v : Str) (bound : List Str), IsComposerRelease bound →
    let a := composerRelease bound
    let cmp := Composer.compareVersions v a
    ComposerMeans v ('>' :: a) (cmp = .gt) ∧
    ComposerMeans v (['<', '='] ++ a) (cmp ≠ .gt) ∧
    ComposerMeans v (['!', '='] ++ a) (cmp ≠ .eq)

/-- `>=`, `<`, AND written with a space or a comma, and OR, for a stable version. -/
def composerStableComparators : Prop :=
  ∀ (v : Str) (version low high other : List Str), IsStableVersion v version →
    IsComposerRelease low → IsComposerRelease high → IsComposerRelease other →
      let a := composerRelease low
      let b := composerRelease high
      let c := composerRelease other
      let cmp := Composer.compareVersions v
      ComposerMeans v (['>', '='] ++ a) (cmp a ≠ .lt) ∧
      ComposerMeans v ('<' :: a) (cmp a = .lt) ∧
      ComposerMeans v (['>', '='] ++ a ++ [' ', '<'] ++ b) (ComposerBetween v a b) ∧
      ComposerMeans v (['>', '='] ++ a ++ [',', '<'] ++ b) (ComposerBetween v a b) ∧
      ComposerMeans v (['>', '='] ++ a ++ [' ', '<'] ++ b ++ [' ', '|', '|', ' ', '>', '='] ++ c)
        (ComposerBetween v a b ∨ cmp c ≠ .lt)

/-- `^a.b.c` for every version text: from `a.b.c-dev` up to the next value of the first non-zero
component (of `c` when all are zero), with `-dev`. `n` is any digit string with that value. -/
def composerCaretForm : Prop :=
  ∀ v a b c n : Str, IsComponent a → IsComponent b → IsComponent c → isNumeric n = true →
    let text := '^' :: dotted a b c
    let floor := dotted a b c ++ ['-', 'd', 'e', 'v']
    let ceiling := fun x y z => dotted x y z ++ ['-', 'd', 'e', 'v']
    (natOf a ≠ 0 → natOf n = natOf a + 1 →
      ComposerMeans v text (ComposerBetween v floor (ceiling n ['0'] ['0']))) ∧
    (natOf a = 0 → natOf b ≠ 0 → natOf n = natOf b + 1 →
      ComposerMeans v text (ComposerBetween v floor (ceiling a n ['0']))) ∧
    (natOf a = 0 → natOf b = 0 → natOf n = natOf c + 1 →
      ComposerMeans v text (ComposerBetween v floor (ceiling a b n)))

/-- `~a.b` allows the minor and everything after it to grow, for a stable version. -/
def composerTildeMinorForm : Prop :=
  ∀ (v : Str) (version : List Str) (a b n : Str), IsStableVersion v version →
    IsComponent a → IsComponent b → isNumeric n = true → natOf n = natOf a + 1 →
      ComposerMeans v ('~' :: composerRelease [a, b])
        (ComposerBetween v (composerRelease [a, b]) (composerRelease [n, ['0']]))

/-- `~a.b.c` allows the patch to grow, for a stable version of at least two components, with
the major and minor of both written without leading zeros. -/
def composerTildePatchForm : Prop :=
  ∀ (v x y : Str) (rest : List Str) (a b c n : Str), IsStableVersion v (x :: y :: rest) →
    IsComponent a → IsComponent b → IsComponent c → isNumeric n = true → natOf n = natOf b + 1 →
      IsCanonicalNumber x → IsCanonicalNumber y → IsCanonicalNumber a → IsCanonicalNumber b →
        ComposerMeans v ('~' :: dotted a b c)
          (ComposerBetween v (dotted a b c) (dotted a n ['0']))

/-- `a.b.*`, for a stable version of at least three components, with the major and minor of both
written without leading zeros. -/
def composerWildcardForm : Prop :=
  ∀ (v x y z : Str) (rest : List Str) (a b n : Str), IsStableVersion v (x :: y :: z :: rest) →
    IsComponent a → IsComponent b → isNumeric n = true → natOf n = natOf b + 1 →
      IsCanonicalNumber x → IsCanonicalNumber y → IsCanonicalNumber a → IsCanonicalNumber b →
        ComposerMeans v (composerRelease [a, b, ['*']])
          (ComposerBetween v (composerRelease [a, b]) (composerRelease [a, n]))

/-- `low - high`, for a stable version: a `high` of three or more components is included, a
shorter one stands for everything below its next value. -/
def composerHyphenForm : Prop :=
  ∀ (v : Str) (version low : List Str), IsStableVersion v version → IsComposerRelease low →
    let a := composerRelease low
    let text := fun high => a ++ [' ', '-', ' '] ++ composerRelease high
    let cmp := Composer.compareVersions v
    (∀ high, IsComposerRelease high → 3 ≤ high.length →
      ComposerMeans v (text high) (cmp a ≠ .lt ∧ cmp (composerRelease high) ≠ .gt)) ∧
    (∀ x n, IsComponent x → isNumeric n = true → natOf n = natOf x + 1 →
      ComposerMeans v (text [x]) (ComposerBetween v a n)) ∧
    (∀ x y n, IsComponent x → IsComponent y → isNumeric n = true → natOf n = natOf y + 1 →
      ComposerMeans v (text [x, y]) (ComposerBetween v a (composerRelease [x, n])))

/-- VORD-006, the meaning of the forms of "Versions and constraints" in the Composer
documentation, stated on the text, without the model's requirement parser. -/
def composerDocumentedForms : Prop :=
  composerStrictComparators ∧ composerStableComparators ∧ composerCaretForm ∧
    composerTildeMinorForm ∧ composerTildePatchForm ∧ composerWildcardForm ∧ composerHyphenForm

/-- `composerDenotation` is not vacuous: `^1.0 !=1.5.0 || ~3.1` admits `v1.6.0`, not `1.5.0`. -/
theorem composerDenotation_witness :
    ∃ (groups : List (List Str)) (v w : Str), groups ≠ [] ∧
      (∀ group ∈ groups, group ≠ [] ∧ ∀ c ∈ group, ComposerClause c) ∧
      isBounded (composerText ' ' groups) = true ∧
      Composer.stripV (Composer.stripV v) = Composer.stripV v ∧
      Composer.satisfies v (composerText ' ' groups) = true ∧
      Composer.satisfies w (composerText ' ' groups) = false :=
  ⟨[[['^', '1', '.', '0'], ['!', '=', '1', '.', '5', '.', '0']], [['~', '3', '.', '1']]],
    ['v', '1', '.', '6', '.', '0'], ['1', '.', '5', '.', '0'],
    by unfold ComposerClause; decide⟩

/-- Both sides of `composerMatcher` occur: `2.0@dev` accepts `2.0` but has no matcher. -/
theorem composerMatcher_witness :
    ∃ r s v : Str, ComposerAccepted r ∧ IsComposerDevForm (trim r) ∧
      Composer.satisfies v r = true ∧ Composer.compiledMatches v r = none ∧
      ComposerAccepted s ∧ ¬IsComposerDevForm (trim s) ∧
      Composer.compiledMatches v s = some true :=
  ⟨['2', '.', '0', '@', 'd', 'e', 'v'], ['2', '.', '0'], ['2', '.', '0'],
    by unfold ComposerAccepted IsComposerDevForm; decide⟩

/-- The premise of `composerExclusion` is reachable. -/
theorem composerExclusion_witness :
    ∃ r v : Str, ComposerAccepted r ∧ '|' ∉ r ∧ Composer.explicitlyExcluded v r = true :=
  ⟨['>', '=', '1', ' ', '!', '=', '1', '.', '5'], ['1', '.', '5'],
    by unfold ComposerAccepted; decide⟩

/-- The clause forms outside the documented ones satisfy the premise of
`composerClauseDenotation`, and each admits a version. -/
theorem composerClause_witness :
    ∀ pair ∈ ([(['^', '1'], ['1', '.', '5']), (['^', '1', '.', '5'], ['1', '.', '6']),
      (['~', '1'], ['1', '.', '2']), (['=', '1', '.', '0'], ['1', '.', '0']),
      (['=', '=', '1', '.', '0'], ['1', '.', '0']), (['<', '>', '1'], ['2']),
      (['1', '.', '*'], ['1', '.', '5']), (['1', '.', '2'], ['1', '.', '2', '.', '3']),
      (['*'], ['1'])] : List (Str × Str)),
      ComposerClause pair.1 ∧ isBounded pair.1 = true ∧
        Composer.satisfies pair.2 pair.1 = true := by
  unfold ComposerClause
  decide

/-- Both halves of `composerExclusionWhen` are reachable: a `!=` in an AND group, and the gap
of `<1.0 || >=2.0`, which excludes `1.5`. -/
theorem composerExclusionWhen_witness :
    ComposerClause ['!', '=', '1', '.', '5'] ∧ ComposerClause ['<', '1', '.', '0'] ∧
      ComposerClause ['>', '=', '2', '.', '0'] ∧
      IsComposerComparator ['<', '1', '.', '0'] ∧ IsComposerComparator ['>', '=', '2', '.', '0'] ∧
      Composer.explicitlyExcluded ['1', '.', '5']
        (composerText ' ' [[['!', '=', '1', '.', '5']]]) = true ∧
      ¬IsComposerDevForm (composerText ' ' [[['<', '1', '.', '0']], [['>', '=', '2', '.', '0']]]) ∧
      Composer.explicitlyExcluded ['1', '.', '5']
        (composerText ' ' [[['<', '1', '.', '0']], [['>', '=', '2', '.', '0']]]) = true := by
  unfold ComposerClause IsComposerComparator IsComposerDevForm
  decide

/-- The premises of the documented forms hold together, for every operator. -/
theorem composerDocumented_witness :
    ∃ one two : Str, IsComponent one ∧ IsComponent two ∧ isNumeric two = true ∧
      natOf two = natOf one + 1 ∧ IsCanonicalNumber one ∧
      IsStableVersion (composerRelease [one, one, one]) [one, one, one] ∧
      let a := composerRelease [one]
      let b := composerRelease [two]
      (∀ operator ∈ ([['>'], ['<', '='], ['!', '='], ['>', '='], ['<']] : List Str),
        ComposerAccepted (operator ++ a)) ∧
      ComposerAccepted (['>', '='] ++ a ++ [' ', '<'] ++ b) ∧
      ComposerAccepted (['>', '='] ++ a ++ [',', '<'] ++ b) ∧
      ComposerAccepted (['>', '='] ++ a ++ [' ', '<'] ++ b ++ [' ', '|', '|', ' ', '>', '='] ++ b) ∧
      ComposerAccepted ('^' :: dotted one one one) ∧
      ComposerAccepted ('~' :: composerRelease [one, one]) ∧
      ComposerAccepted ('~' :: dotted one one one) ∧
      ComposerAccepted (composerRelease [one, one, ['*']]) ∧
      ComposerAccepted (a ++ [' ', '-', ' '] ++ b) ∧
      ComposerAccepted (a ++ [' ', '-', ' '] ++ composerRelease [two, one]) ∧
      ComposerAccepted (a ++ [' ', '-', ' '] ++ composerRelease [two, one, one]) :=
  ⟨['1'], ['2'], by
    unfold IsComponent IsCanonicalNumber IsStableVersion IsComposerRelease ComposerAccepted
      IsComponent
    decide⟩

end Deps.Spec
