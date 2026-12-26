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

/-- A clause without a leading `v` and, unless it is a comparator, without its `@stability`
flag: the flag of a comparator moves its bound. A clause of wildcards alone keeps the `v`, as
`v*` is not the bare `*`. -/
def composerStem (clause : Str) : Str :=
  match Composer.stripV clause with
  | '>' :: rest => '>' :: rest
  | '<' :: rest => '<' :: rest
  | '=' :: rest => '=' :: rest
  | '!' :: '=' :: rest => '!' :: '=' :: rest
  | other =>
    let stem := (Composer.stripFlag other).1
    if other ≠ clause ∧ (splitOnP (· == '.') stem).all Heuristic.isWildcard = true then 'v' :: stem
    else stem

/-- The candidate starts with a number after its `v`, so it is a release or a numeric branch:
`^`, `~` and wildcard ranges admit no named branch, such as `dev-master`. -/
def ComposerStartsNumeric (v : Str) : Prop :=
  (Composer.stripV v).head?.any Char.isDigit = true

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

/-- The numbers of a dotted text, of any width. -/
def composerNumbers (text : Str) : Option (List Nat) :=
  (composerSegments text).mapM Composer.parseNumber

/-- The operand of `^` or `~`: its numbers, how many segments it writes, and the text of the
lower edge. A numeric branch (`2.0.x-dev`) writes one segment more than it has numbers and is its
own lower edge. Otherwise the edge takes `-dev` unless the operand names a stability or carries
build metadata. -/
def composerOperand (bound : Str) : Option (List Nat × Nat × Str) :=
  match Composer.branchSeries bound with
  | some series => (composerNumbers series).map fun nums => (nums, nums.length + 1, bound)
  | none =>
    let parts := Composer.splitCore bound
    (composerNumbers parts.1).map fun nums =>
      (nums, nums.length,
        match parts.2 with
        | some suffix => parts.1 ++ '-' :: suffix
        | none => if '+' ∈ bound then parts.1 else parts.1 ++ ['-', 'd', 'e', 'v'])

/-- `v` is no named branch and lies from `floor` up to the `-dev` of `ceiling`. -/
def ComposerInRange (v floor : Str) (ceiling : List Nat) : Prop :=
  ComposerStartsNumeric v ∧
  let key := Composer.versionKey (Composer.stripV v)
  Composer.cmpKey key (Composer.versionKey floor) ≠ .lt ∧
    Composer.cmpKey key ⟨ceiling, [.dev, .close]⟩ = .lt

/-- `^bound`: from the lower edge of the operand up to the `-dev` of its caret ceiling. A bound
that is not numeric admits nothing. -/
def ComposerInCaret (v bound : Str) : Prop :=
  match composerOperand bound with
  | some (nums, _, floor) => ComposerInRange v floor (composerCaretCeiling nums)
  | none => False

/-- The ceiling of `~`: the next-to-last written segment, or the only one, plus one. -/
def composerTildeCeiling (nums : List Nat) (segments : Nat) : List Nat :=
  match (nums.take (max (segments - 1) 1)).reverse with
  | last :: init => ((last + 1) :: init).reverse
  | [] => []

/-- The text `~` reads: trailing wildcard segments count as one `0`. -/
def composerTildeText (bound : Str) : Str :=
  match composerSegments bound with
  | [] => bound
  | first :: rest =>
    if rest.getLast?.any Heuristic.isWildcard = true then
      List.intercalate ['.'] (first :: (rest.reverse.dropWhile Heuristic.isWildcard).reverse) ++
        ['.', '0']
    else bound

/-- `~bound`: from the lower edge of the operand up to the `-dev` of its tilde ceiling. A bound
that is not numeric admits nothing. -/
def ComposerInTilde (v bound : Str) : Prop :=
  match composerOperand (composerTildeText bound) with
  | some (nums, segments, floor) => ComposerInRange v floor (composerTildeCeiling nums segments)
  | none => False

/-- The range of a wildcard clause whose text before the wildcards is `numbers`: from its `-dev`
up to the `-dev` of its next value. -/
def ComposerInWildcard (v : Str) (numbers : Str) : Prop :=
  ComposerStartsNumeric v ∧
  match composerNumbers (Composer.stripV numbers) with
  | some nums =>
    let key := Composer.versionKey (Composer.stripV v)
    Composer.cmpKey key ⟨nums, [.dev, .close]⟩ ≠ .lt ∧
      Composer.cmpKey key
        ⟨nums.dropLast ++ [nums.getLast?.getD 0 + 1], [.dev, .close]⟩ = .lt
  | none => False

/-- A clause without an operator: a trailing wildcard gives the range of the text before it, and
any other text is exact, the versions compared with zero padding when both have a numeric core. -/
def ComposerInPlain (v stem : Str) : Prop :=
  if (composerSegments stem).getLast?.any Heuristic.isWildcard = true then
    ComposerInWildcard v (List.intercalate ['.']
      ((composerSegments stem).reverse.dropWhile Heuristic.isWildcard).reverse)
  else
    Composer.stripV v = stem ∨
      (Composer.hasValidCore stem = true ∧ Composer.hasValidCore (Composer.stripV v) = true ∧
        Composer.compareVersions (Composer.stripV v) stem = .eq)

/-- The version `>=` and `<` compare against: `-dev` is added to a text without a suffix. -/
def composerDevBound (a : Str) : Str :=
  if (Composer.splitCore a).2 = none ∧ (Composer.splitCore a).1 ≠ [] then
    (Composer.splitCore a).1 ++ ['-', 'd', 'e', 'v']
  else a

/-- The stability word a flag other than `@stable` adds to a bound. -/
def composerFlagWord : Composer.Stability → Option Str
  | .dev => some ['d', 'e', 'v']
  | .alpha => some ['a', 'l', 'p', 'h', 'a']
  | .beta => some ['b', 'e', 't', 'a']
  | .rc => some ['R', 'C']
  | .stable => none

/-- The bound of the operand `a` of a comparator other than `=`: its flag qualifies a version
with no suffix, a `stable` one or a `patch` one, which keeps its suffix; otherwise `plain` of the
version as written. -/
def composerQualifiedBound (plain : Str → Str) (a : Str) : Str :=
  let written := Composer.stripFlag a
  let text := Composer.stripV written.1
  let parts := Composer.splitCore text
  match written.2.bind composerFlagWord with
  | some word =>
    if parts.1 = [] then plain text
    else
      match parts.2 with
      | none => parts.1 ++ '-' :: word
      | some suffix =>
        if suffix.map Char.toLower = ['s', 't', 'a', 'b', 'l', 'e'] then parts.1 ++ '-' :: word
        else if Composer.isStablePatch suffix = true then Composer.stripBuild text ++ '-' :: word
        else plain text
  | none => plain text

/-- How `v` stands to the bound of `>=` or `<`, which carries `-dev` when it has no suffix. -/
def composerBoundRel (v a : Str) : Composer.Relation :=
  Composer.relate (Composer.stripV v) (composerQualifiedBound composerDevBound a)

/-- How `v` stands to the bound of `<=`, `>`, `!=` or `<>`. -/
def composerStrictRel (v a : Str) : Composer.Relation :=
  Composer.relate (Composer.stripV v) (composerQualifiedBound id a)

/-- How `v` stands to the operand of `=` or `==`, whose flag changes nothing. -/
def composerEqualRel (v a : Str) : Composer.Relation :=
  Composer.relate (Composer.stripV v) (Composer.stripV (Composer.stripFlag a).1)

/-- Both sides are releases or numeric branches, and their order is in `p`. A named branch has
no place in the order, so it is never ordered. -/
def ComposerOrdered (relation : Composer.Relation) (p : Ordering → Prop) : Prop :=
  ∃ ordering, relation = .ordered ordering ∧ p ordering

/-- The same release, or the same named branch. -/
def ComposerSame (relation : Composer.Relation) : Prop :=
  relation = .ordered .eq ∨ relation = .sameBranch

/-- The set one clause denotes, read on its `composerStem`. A named branch meets only `=` of its
own name, `!=` of anything else and a bare `*`, `x` or `X`; any other spelling made of wildcards
alone, such as `v*` or `*.*`, is `>=0.0.0.0-dev` (#2725). -/
def ComposerInClause (v : Str) : Str → Prop
  | '^' :: bound => ComposerInCaret v (Composer.stripV bound)
  | '~' :: bound => ComposerInTilde v (Composer.stripV bound)
  | '>' :: '=' :: a => ComposerOrdered (composerBoundRel v a) (· ≠ .lt)
  | '<' :: '=' :: a => ComposerOrdered (composerStrictRel v a) (· ≠ .gt)
  | '!' :: '=' :: a => ¬ComposerSame (composerStrictRel v a)
  | '<' :: '>' :: a => ¬ComposerSame (composerStrictRel v a)
  | '>' :: a => ComposerOrdered (composerStrictRel v a) (· = .gt)
  | '<' :: a => ComposerOrdered (composerBoundRel v a) (· = .lt)
  | '=' :: '=' :: a => ComposerSame (composerEqualRel v a)
  | '=' :: a => ComposerSame (composerEqualRel v a)
  | stem =>
    if stem = [] ∨ Heuristic.isWildcard stem = true then True
    else if (composerSegments (Composer.stripV stem)).all Heuristic.isWildcard = true then
      ComposerOrdered (composerBoundRel v ['0', '.', '0', '.', '0', '.', '0']) (· ≠ .lt)
    else ComposerInPlain v stem

/-- VORD-006: what every single constraint means, so that with `composerDenotation` every
canonical requirement has a meaning. -/
def composerClauseDenotation : Prop :=
  ∀ v c : Str, ComposerClause c → isBounded c = true →
    (Composer.satisfies v c = true ↔ ComposerInClause v (composerStem c))

/-- VORD-006: a numeric branch `a.b.x-dev`, of up to four segments, is at the top of its
series: it equals `a.b.9999999.9999999-dev`, as `composer/semver` normalizes it (#2715). -/
def composerNumericBranch : Prop :=
  ∀ (components : List Str) (wildcards : Nat),
    components ≠ [] → (∀ c ∈ components, isNumeric c = true) → 1 ≤ wildcards →
    components.length + wildcards ≤ 4 →
      Composer.compareVersions
        (List.intercalate ['.'] (components ++ List.replicate wildcards ['x']) ++
          ['-', 'd', 'e', 'v'])
        (List.intercalate ['.']
          (components ++ List.replicate (4 - components.length)
            ['9', '9', '9', '9', '9', '9', '9']) ++ ['-', 'd', 'e', 'v']) = .eq

/-- The premises of `composerNumericBranch` hold for `1.2.x-dev`. -/
theorem composerNumericBranch_witness :
    ∃ (components : List Str) (wildcards : Nat),
      components ≠ [] ∧ (∀ c ∈ components, isNumeric c = true) ∧ 1 ≤ wildcards ∧
      components.length + wildcards ≤ 4 :=
  ⟨[['1'], ['2']], 1, by decide⟩

/-- VORD-006: a named branch, a text that does not start with a number after its `v`, is below
every text that does, and `dev-*` branches are ordered by name (#2714). -/
def composerNamedBranchOrder : Prop :=
  (∀ v w : Str, (Composer.stripV v).head?.any Char.isDigit = false →
    (Composer.stripV w).head?.any Char.isDigit = true → Composer.compareVersions v w = .lt) ∧
  ∀ x y : Str, Composer.compareVersions (['d', 'e', 'v', '-'] ++ x) (['d', 'e', 'v', '-'] ++ y) =
    cmpStr x y

/-- The premises of `composerNamedBranchOrder` hold for `dev-master` and `1.0`. -/
theorem composerNamedBranchOrder_witness :
    ∃ v w : Str, (Composer.stripV v).head?.any Char.isDigit = false ∧
      (Composer.stripV w).head?.any Char.isDigit = true :=
  ⟨['d', 'e', 'v', '-', 'm', 'a', 's', 't', 'e', 'r'], ['1', '.', '0'], by decide⟩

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

/-- VORD-006: an explicitly excluded version is not admitted, so a `!=` or a gap of one `||`
branch excludes nothing another branch admits. -/
def composerExclusion : Prop :=
  ∀ r v : Str, ComposerAccepted r → Composer.explicitlyExcluded v r = true →
    Composer.satisfies v r = false

/-- `clause` is a `!=` or `<>` that names `v`. -/
def ComposerBans (v clause : Str) : Prop :=
  match composerStem clause with
  | '!' :: '=' :: a => ComposerSame (composerStrictRel v a)
  | '<' :: '>' :: a => ComposerSame (composerStrictRel v a)
  | _ => False

/-- `v` is above what the comparator admits, in the order of releases. -/
def ComposerPast (v : Str) : Str → Prop
  | '<' :: '=' :: a => ComposerOrdered (composerStrictRel v a) (· = .gt)
  | '<' :: '>' :: _ => False
  | '<' :: a => ComposerOrdered (composerBoundRel v a) (· ≠ .lt)
  | '=' :: '=' :: a => ComposerOrdered (composerEqualRel v a) (· = .gt)
  | '=' :: a => ComposerOrdered (composerEqualRel v a) (· = .gt)
  | _ => False

/-- `v` is below what the comparator admits, in the order of releases. -/
def ComposerShort (v : Str) : Str → Prop
  | '>' :: '=' :: a => ComposerOrdered (composerBoundRel v a) (· = .lt)
  | '>' :: a => ComposerOrdered (composerStrictRel v a) (· ≠ .gt)
  | '=' :: '=' :: a => ComposerOrdered (composerEqualRel v a) (· = .lt)
  | '=' :: a => ComposerOrdered (composerEqualRel v a) (· = .lt)
  | _ => False

/-- One of `>=`, `>`, `<=`, `<`, `=`, `==`, `!=`, `<>`. -/
def IsComposerComparator (clause : Str) : Prop :=
  (composerStem clause).head?.any
    (fun c => c == '>' || c == '<' || c == '=' || c == '!') = true

/-- VORD-006, when a version is explicitly excluded, for a requirement that has a matcher. In
one AND group: exactly when a `!=` names it. In a union of single comparators: when a `!=` names
it and no branch admits it, or no branch admits it although one is below it and another above
it. -/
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
          (∀ c ∈ branches, Composer.satisfies v c = false) ∧
            ((∃ c ∈ branches, ComposerBans v c) ∨
              (∃ c ∈ branches, ComposerPast v (composerStem c)) ∧
              ∃ c ∈ branches, ComposerShort v (composerStem c)))

/-- The dotted text of numeric components. -/
def composerRelease (components : List Str) : Str :=
  List.intercalate ['.'] components

/-- A component of a written release: a digit string of any width (#2710). -/
def IsComposerNumber (s : Str) : Prop := isNumeric s = true

/-- At least one component, with no size limit. -/
def IsComposerRelease (components : List Str) : Prop :=
  components ≠ [] ∧ ∀ c ∈ components, IsComposerNumber c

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

/-- `>`, `<=` and `!=` for every version text; `<=` admits only one that starts with a number,
so no named branch. -/
def composerStrictComparators : Prop :=
  ∀ (v : Str) (bound : List Str), IsComposerRelease bound →
    let a := composerRelease bound
    let cmp := Composer.compareVersions v a
    ComposerMeans v ('>' :: a) (cmp = .gt) ∧
    ComposerMeans v (['<', '='] ++ a)
      ((Composer.stripV v).head?.any Char.isDigit = true ∧ cmp ≠ .gt) ∧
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
  ∀ v a b c n : Str, IsComposerNumber a → IsComposerNumber b → IsComposerNumber c → isNumeric n = true →
    let text := '^' :: dotted a b c
    let floor := dotted a b c ++ ['-', 'd', 'e', 'v']
    let ceiling := fun x y z => dotted x y z ++ ['-', 'd', 'e', 'v']
    (natOf a ≠ 0 → natOf n = natOf a + 1 →
      ComposerMeans v text
        (ComposerStartsNumeric v ∧ ComposerBetween v floor (ceiling n ['0'] ['0']))) ∧
    (natOf a = 0 → natOf b ≠ 0 → natOf n = natOf b + 1 →
      ComposerMeans v text
        (ComposerStartsNumeric v ∧ ComposerBetween v floor (ceiling a n ['0']))) ∧
    (natOf a = 0 → natOf b = 0 → natOf n = natOf c + 1 →
      ComposerMeans v text (ComposerStartsNumeric v ∧ ComposerBetween v floor (ceiling a b n)))

/-- `~a.b` allows the minor and everything after it to grow, for a stable version. -/
def composerTildeMinorForm : Prop :=
  ∀ (v : Str) (version : List Str) (a b n : Str), IsStableVersion v version →
    IsComposerNumber a → IsComposerNumber b → isNumeric n = true → natOf n = natOf a + 1 →
      ComposerMeans v ('~' :: composerRelease [a, b])
        (ComposerBetween v (composerRelease [a, b]) (composerRelease [n, ['0']]))

/-- `~a.b.c` allows the patch to grow, for a stable version. -/
def composerTildePatchForm : Prop :=
  ∀ (v : Str) (version : List Str) (a b c n : Str), IsStableVersion v version →
    IsComposerNumber a → IsComposerNumber b → IsComposerNumber c → isNumeric n = true → natOf n = natOf b + 1 →
      ComposerMeans v ('~' :: dotted a b c)
        (ComposerBetween v (dotted a b c) (dotted a n ['0']))

/-- `a.b.*`, for a stable version. -/
def composerWildcardForm : Prop :=
  ∀ (v : Str) (version : List Str) (a b n : Str), IsStableVersion v version →
    IsComposerNumber a → IsComposerNumber b → isNumeric n = true → natOf n = natOf b + 1 →
      ComposerMeans v (composerRelease [a, b, ['*']])
        (ComposerBetween v (composerRelease [a, b]) (composerRelease [a, n]))

/-- A bare version is exact, missing components being `0`, for a stable version: `1.2` is
`1.2.0.0` and admits no `1.2.5`. -/
def composerExactForm : Prop :=
  ∀ (v : Str) (version bound : List Str), IsStableVersion v version → IsComposerRelease bound →
    let a := composerRelease bound
    ComposerMeans v a (Composer.compareVersions v a = .eq)

/-- `>=a` and `<a` compare with `a-dev`, for every version text, so that `<2.0` excludes the
pre-releases of `2.0` and `>=2.0` includes them; `<a` admits only a text that starts with a
number. -/
def composerDevBoundForm : Prop :=
  ∀ (v : Str) (bound : List Str), IsComposerRelease bound →
    let a := composerRelease bound
    let cmp := Composer.compareVersions v (a ++ ['-', 'd', 'e', 'v'])
    ComposerMeans v (['>', '='] ++ a) (cmp ≠ .lt) ∧
    ComposerMeans v ('<' :: a)
      ((Composer.stripV v).head?.any Char.isDigit = true ∧ cmp = .lt)

/-- `low - high`, for a stable version: a `high` of three or more components is included, a
shorter one stands for everything below its next value. -/
def composerHyphenForm : Prop :=
  ∀ (v : Str) (version low : List Str), IsStableVersion v version → IsComposerRelease low →
    let a := composerRelease low
    let text := fun high => a ++ [' ', '-', ' '] ++ composerRelease high
    let cmp := Composer.compareVersions v
    (∀ high, IsComposerRelease high → 3 ≤ high.length →
      ComposerMeans v (text high) (cmp a ≠ .lt ∧ cmp (composerRelease high) ≠ .gt)) ∧
    (∀ x n, IsComposerNumber x → isNumeric n = true → natOf n = natOf x + 1 →
      ComposerMeans v (text [x]) (ComposerBetween v a n)) ∧
    (∀ x y n, IsComposerNumber x → IsComposerNumber y → isNumeric n = true → natOf n = natOf y + 1 →
      ComposerMeans v (text [x, y]) (ComposerBetween v a (composerRelease [x, n])))

/-- VORD-006, the meaning of the forms of "Versions and constraints" in the Composer
documentation, stated on the text, without the model's requirement parser. -/
def composerDocumentedForms : Prop :=
  composerStrictComparators ∧ composerStableComparators ∧ composerCaretForm ∧
    composerTildeMinorForm ∧ composerTildePatchForm ∧ composerWildcardForm ∧ composerHyphenForm ∧
    composerExactForm ∧ composerDevBoundForm

/-- VORD-006, the up-to-date verdict: the shared heuristic of `Deps.Spec.Heuristic` on the
requirement without the `@stability` flags of its non-comparator terms. Without an `@` it is that
heuristic on the requirement with no space after `>`, `<` or `=`; a flag on a single caret term,
`^8@beta` as `^1.2.3@beta`, changes no verdict; and a `@flag` branch beside a caret admits every
version, so it is up to date. -/
def composerUpToDate : Prop :=
  (∀ r latest : Str, '@' ∉ r →
    Composer.upToDate r latest =
      Heuristic.upToDate .leftmostNonZero Composer.satisfies (Composer.normalizeOps false r)
        latest) ∧
  (∀ operand flag latest : Str,
    (∀ x ∈ operand, isSpace x = false ∧ x ≠ ',' ∧ x ≠ '|' ∧ x ≠ '@') →
    (Composer.parseStability flag).isSome = true →
      Composer.upToDate ('^' :: operand ++ '@' :: flag) latest =
        Composer.upToDate ('^' :: operand) latest) ∧
  ∀ a b c flag v : Str, IsComponent a → IsComponent b → IsComponent c →
    (Composer.parseStability flag).isSome = true →
      let r := '^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag
      Composer.satisfies v r = true ∧ Composer.upToDate r v = true

/-- `composerUpToDate` is not vacuous: `^8.0.0@beta` is up to date at `8.2.0`, not at `9.0.0`. -/
theorem composerUpToDate_witness :
    ∃ eight zero flag v w : Str, IsComponent eight ∧ IsComponent zero ∧
      (Composer.parseStability flag).isSome = true ∧
      Composer.upToDate ('^' :: dotted eight zero zero ++ '@' :: flag) v = true ∧
      Composer.upToDate ('^' :: dotted eight zero zero ++ '@' :: flag) w = false :=
  ⟨['8'], ['0'], ['b', 'e', 't', 'a'], ['8', '.', '2', '.', '0'], ['9', '.', '0', '.', '0'],
    by unfold IsComponent; decide⟩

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

/-- The premises of `composerExclusion` are reachable for a union, where only the gap between
the branches excludes. -/
theorem composerExclusion_witness :
    ∃ r v : Str, ComposerAccepted r ∧ '|' ∈ r ∧ Composer.explicitlyExcluded v r = true :=
  ⟨['<', '1', '.', '0', ' ', '|', '|', ' ', '>', '=', '2', '.', '0'], ['1', '.', '5'],
    by unfold ComposerAccepted; decide⟩

/-- `v*` and `*.*` satisfy the premise of `composerClauseDenotation`, admit a release and reject
`dev-master`, which the bare `*` admits (#2725). -/
theorem composerWildcard_witness :
    (∀ clause ∈ ([['v', '*'], ['*', '.', '*']] : List Str),
      ComposerClause clause ∧ isBounded clause = true ∧
        Composer.satisfies ['1'] clause = true ∧
        Composer.satisfies ['d', 'e', 'v', '-', 'm', 'a', 's', 't', 'e', 'r'] clause = false) ∧
    Composer.satisfies ['d', 'e', 'v', '-', 'm', 'a', 's', 't', 'e', 'r'] ['*'] = true := by
  unfold ComposerClause
  decide

/-- The clause forms outside the documented ones satisfy the premise of
`composerClauseDenotation`, and each admits a version. -/
theorem composerClause_witness :
    ∀ pair ∈ ([(['^', '1'], ['1', '.', '5']), (['^', '1', '.', '5'], ['1', '.', '6']),
      (['~', '1'], ['1', '.', '2']), (['=', '1', '.', '0'], ['1', '.', '0']),
      (['=', '=', '1', '.', '0'], ['1', '.', '0']), (['<', '>', '1'], ['2']),
      (['1', '.', '*'], ['1', '.', '5']), (['1', '.', '2'], ['1', '.', '2', '.', '0']),
      (['*'], ['1']),
      (['<', '2', '.', '0', '@', 'b', 'e', 't', 'a'], ['1', '.', '5'])] : List (Str × Str)),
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
    ∃ one two : Str, IsComposerNumber one ∧ IsComposerNumber two ∧ isNumeric two = true ∧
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
      ComposerAccepted (composerRelease [one, two]) ∧
      (Composer.stripV (composerRelease [one, one, one])).head?.any Char.isDigit = true ∧
      ComposerAccepted (a ++ [' ', '-', ' '] ++ b) ∧
      ComposerAccepted (a ++ [' ', '-', ' '] ++ composerRelease [two, one]) ∧
      ComposerAccepted (a ++ [' ', '-', ' '] ++ composerRelease [two, one, one]) :=
  ⟨['1'], ['2'], by
    unfold IsComposerNumber IsCanonicalNumber IsStableVersion IsComposerRelease ComposerAccepted
      IsComposerNumber
    decide⟩

end Deps.Spec
