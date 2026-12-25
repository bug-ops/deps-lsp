import Deps.Model.Pep440
import Deps.Spec.Order
import Deps.Spec.Heuristic

/-!
# PEP 440 statements (VORD-011)

The documented forms follow "Version specifiers" of the Python Packaging User Guide and
"Dependency specification" of Poetry. A candidate that is *public* has its local label dropped.
-/

namespace Deps.Spec

open Deps.Model Deps.Model.Pep440

/-- `v` without its local label. -/
def pep440Public (v : Version) : Version :=
  { v with localLabel := [] }

/-- Equal release numbers, the shorter release padded with zeros. The epoch is not compared. -/
def Pep440SameRelease (a b : Version) : Prop :=
  cmpRelease a.release b.release = .eq

/-- `x` is a pre-release of `bound`, which is final: of its release when `bound` has no post
segment, and of that post-release when it has one. -/
def Pep440PreReleaseOf (bound x : Version) : Prop :=
  x.epoch = bound.epoch ∧ Pep440SameRelease bound x ∧
    ((bound.post = none ∧ anyPrerelease x = true) ∨
      (bound.post ≠ none ∧ x.post = bound.post ∧ x.pre = none ∧ x.dev ≠ none))

/-- `x` is a post-release of `bound`, which is not itself a post-release or development
release. -/
def Pep440PostReleaseOf (bound x : Version) : Prop :=
  x.post ≠ none ∧ x.epoch = bound.epoch ∧ Pep440SameRelease bound x ∧ x.pre = bound.pre ∧
    bound.post = none ∧ bound.dev = none

/-- VORD-011: the order of parsed PEP 440 versions is a total preorder. -/
def pep440TotalPreorder : Prop :=
  IsTotalPreorder cmpVersion

/-- VORD-011: two strings are ordered exactly when both parse, by the order of their versions. -/
def pep440TryCompare : Prop :=
  ∀ (a b : Str) (o : Ordering),
    Pep440.tryCompare a b = some o ↔
      ∃ x y, parseVersion a = some x ∧ parseVersion b = some y ∧ cmpVersion x y = o

/-- A version without a local label. -/
def pep440Of (epoch : Nat) (release : List Nat) (pre : Option Prerelease)
    (post dev : Option Nat) : Version :=
  { epoch, release, pre, post, dev, localLabel := [] }

/-- `a` before `b` before `rc`, then by number. -/
def Pep440EarlierPre (p q : Prerelease) : Prop :=
  (p.kind = .alpha ∧ q.kind = .beta) ∨ (p.kind = .alpha ∧ q.kind = .rc) ∨
    (p.kind = .beta ∧ q.kind = .rc) ∨ (p.kind = q.kind ∧ p.number < q.number)

/-- VORD-011, "Summary of permitted suffixes and relative ordering": epoch, then release, then
`.devN`, `aN`, `bN`, `rcN`, the final release and `.postN`; a development release precedes the
release it is a development of, and a local label follows its public version. A development
number of `u64::MAX` is excluded: it ties with the release that has none. -/
def pep440DocumentedOrder : Prop :=
  (∀ x y : Version, x.epoch < y.epoch → cmpVersion x y = .lt) ∧
  (∀ x y : Version, x.epoch = y.epoch → cmpRelease x.release y.release = .lt →
    cmpVersion x y = .lt) ∧
  (∀ (head left right : List Nat) (n m : Nat), n < m →
    cmpRelease (head ++ n :: left) (head ++ m :: right) = .lt) ∧
  (∀ release : List Nat, cmpRelease release (release ++ [0]) = .eq) ∧
  (∀ (e : Nat) (r : List Nat) (p q : Prerelease) (n m : Nat) (post post' dev dev' : Option Nat),
    let final := pep440Of e r none none none
    cmpVersion (pep440Of e r none none (some n)) (pep440Of e r (some p) post dev) = .lt ∧
    (Pep440EarlierPre p q →
      cmpVersion (pep440Of e r (some p) post dev) (pep440Of e r (some q) post' dev') = .lt) ∧
    cmpVersion (pep440Of e r (some p) post dev) final = .lt ∧
    cmpVersion final (pep440Of e r none (some n) dev) = .lt ∧
    cmpVersion (pep440Of e r (some p) none dev) (pep440Of e r (some p) (some n) dev') = .lt ∧
    (n < m →
      cmpVersion (pep440Of e r none none (some n)) (pep440Of e r none none (some m)) = .lt ∧
      cmpVersion (pep440Of e r none (some n) dev) (pep440Of e r none (some m) dev') = .lt) ∧
    (n < 18446744073709551615 →
      cmpVersion (pep440Of e r (some p) none (some n)) (pep440Of e r (some p) none none) = .lt ∧
      cmpVersion (pep440Of e r none (some m) (some n)) (pep440Of e r none (some m) none) = .lt)) ∧
  (∀ (x : Version) (label more : List LocalSegment), more ≠ [] →
    cmpVersion { x with localLabel := label } { x with localLabel := label ++ more } = .lt) ∧
  (∀ (n m : Nat) (s : Str), cmpSegment (.number n) (.string s) = .gt ∧
    (n < m → cmpSegment (.number n) (.number m) = .lt))

/-- The premise of the requirement statements: recognised and within the length cap. -/
def Pep440Accepted (r : Str) : Prop :=
  Pep440.recognised r = true ∧ isBounded r = true

/-- Two releases agree on the positions that both have. -/
def Pep440Agree (a b : List Nat) : Prop :=
  ∀ pair ∈ a.zip b, pair.1 = pair.2

/-- `release` is in the series of `series`, a shorter release being padded with zeros. -/
def Pep440InSeries (series release : List Nat) : Prop :=
  Pep440Agree series (release ++ List.replicate series.length 0)

/-- The set one specifier denotes: as `pep440_rs` reads it, except that `==V.*` and `!=V.*` pad a
shorter candidate with zeros, and `<V` and `>V` compare the public candidate and leave out only
the pre-releases and post-releases of `V` itself. -/
def Pep440InSpecifier (x : Version) (spec : Specifier) : Prop :=
  let bound := spec.version
  let candidate := if bound.localLabel = [] then pep440Public x else x
  let order := cmpVersion candidate bound
  match spec.op with
  | .equal => order = .eq
  | .equalStar => bound.epoch = x.epoch ∧ Pep440InSeries bound.release x.release
  | .exactEqual => bound = x
  | .notEqual => order ≠ .eq
  | .notEqualStar => ¬(bound.epoch = x.epoch ∧ Pep440InSeries bound.release x.release)
  | .tildeEqual =>
    bound.epoch = x.epoch ∧ Pep440Agree bound.release.dropLast x.release ∧ order ≠ .lt
  | .greaterThanEqual => order ≠ .lt
  | .lessThanEqual => order ≠ .gt
  | .greaterThan =>
    cmpVersion (pep440Public x) bound = .gt ∧
      ¬(x.post ≠ none ∧
        cmpVersion { pep440Public x with post := none, dev := none } bound = .eq)
  | .lessThan =>
    cmpVersion (pep440Public x) bound = .lt ∧
      (anyPrerelease bound = false →
        cmpVersion (pep440Public x) { bound with dev := some 0 } = .lt)

/-- A union of specifier sets: every specifier of one branch holds. -/
def Pep440InRequirement (x : Version) (requirement : Requirement) : Prop :=
  ∃ branch ∈ requirement.branches, ∀ spec ∈ branch, Pep440InSpecifier x spec

/-- Some specifier names a local version. -/
def Pep440HasLocal (requirement : Requirement) : Prop :=
  ∃ spec ∈ requirement.branches.flatten, spec.version.localLabel ≠ []

/-- VORD-011: `satisfies` is membership in the union of the specifier sets, Poetry shapes
included. The matcher answers the same, and there is none for a placeholder or for a requirement
that names a local version. -/
def pep440Denotation : Prop :=
  (∀ r v : Str, hasPlaceholder r = true →
    Pep440.recognised r = false ∧ compiledMatches v r = none) ∧
  ∀ r : Str, Pep440Accepted r →
    ∃ requirement, parseRequirement r = some requirement ∧ ∀ v : Str,
      let denoted := ∃ x, parseVersion v = some x ∧ Pep440InRequirement x requirement
      (Pep440.satisfies v r = true ↔ denoted) ∧
      (Pep440HasLocal requirement → compiles r = false ∧ compiledMatches v r = none) ∧
      (¬Pep440HasLocal requirement →
        compiles r = true ∧ (compiledMatches v r = some true ↔ denoted) ∧
          (compiledMatches v r).isSome = (parseVersion v).isSome)

/-- VORD-011, `explicitly_excludes`: a `!=` of any branch names the version. Without a `|` an
excluded version is not admitted. -/
def pep440Exclusion : Prop :=
  ∀ r : Str, Pep440Accepted r →
    ∃ requirement, parseRequirement r = some requirement ∧ ∀ v : Str,
      (explicitlyExcluded v r = true ↔
        ¬Pep440HasLocal requirement ∧ ∃ x, parseVersion v = some x ∧
          ∃ spec ∈ requirement.branches.flatten,
            (spec.op = .notEqual ∨ spec.op = .notEqualStar) ∧ ¬Pep440InSpecifier x spec) ∧
      ('|' ∉ r → explicitlyExcluded v r = true → Pep440.satisfies v r = false)

/-- A version operand: it parses to `parsed`, starts with a digit and has no operator, space,
wildcard or local label. -/
def Pep440Operand (a : Str) (parsed : Version) : Prop :=
  parseVersion a = some parsed ∧ (∃ c, a.head? = some c ∧ c.isDigit = true) ∧
    ∀ c ∈ a, c.isAlphanum = true ∨ c = '.' ∨ c = '!' ∨ c = '-' ∨ c = '_'

/-- `requirement` is accepted and `v` satisfies it exactly when `meaning` holds. -/
def Pep440Means (v requirement : Str) (meaning : Prop) : Prop :=
  Pep440Accepted requirement → (Pep440.satisfies v requirement = true ↔ meaning)

/-- `<upper` for a final release of epoch `0`: below it and not one of its pre-releases. -/
def Pep440Below (x : Version) (upper : List Nat) : Prop :=
  cmpVersion (pep440Public x) (releaseOnly 0 upper) = .lt ∧
    ¬(x.epoch = 0 ∧ anyPrerelease x = true ∧ cmpRelease upper x.release = .eq)

/-- A Poetry range: at least `lower` and below `upper`, both release numbers of epoch `0`. -/
def Pep440Within (v requirement : Str) (x : Version) (lower upper : List Nat) : Prop :=
  Pep440Means v requirement
    (cmpVersion (pep440Public x) (releaseOnly 0 lower) ≠ .lt ∧ Pep440Below x upper)

/-- VORD-011, the operators of PEP 440 and a bare Poetry version. Stated on the text, without the
model's requirement parser. The one premise leaves out, for a `>V` whose development number is
`2^64 - 1` (which `pep440_rs` orders as no development release), the post-releases of its
release. Pre-releases are not excluded
implicitly. -/
def pep440DocumentedOperators : Prop :=
  ∀ (v a b : Str) (x va vb : Version), parseVersion v = some x → Pep440Operand a va →
      Pep440Operand b vb →
    let order := cmpVersion (pep440Public x)
    let below (bound : Version) : Prop :=
      order bound = .lt ∧ (anyPrerelease bound = false → ¬Pep440PreReleaseOf bound x)
    Pep440Means v a (order va = .eq) ∧
    Pep440Means v (['=', '='] ++ a) (order va = .eq) ∧
    Pep440Means v (['!', '='] ++ a) (order va ≠ .eq) ∧
    Pep440Means v (['>', '='] ++ a) (order va ≠ .lt) ∧
    Pep440Means v (['<', '='] ++ a) (order va ≠ .gt) ∧
    Pep440Means v ('<' :: a) (below va) ∧
    (¬(va.dev = some 18446744073709551615 ∧ x.post ≠ none ∧ Pep440SameRelease va x ∧
          x.epoch = va.epoch) →
      Pep440Means v ('>' :: a) (order va = .gt ∧ ¬Pep440PostReleaseOf va x)) ∧
    Pep440Means v (['~', '='] ++ a)
      (order va ≠ .lt ∧ x.epoch = va.epoch ∧
        (x.release ++ List.replicate va.release.length 0).take (va.release.length - 1) =
          va.release.dropLast) ∧
    (va.pre = none → va.post = none → va.dev = none →
      let prefixed := x.epoch = va.epoch ∧
        va.release <+: x.release ++ List.replicate va.release.length 0
      Pep440Means v (['=', '='] ++ a ++ ['.', '*']) prefixed ∧
      Pep440Means v (['!', '='] ++ a ++ ['.', '*']) (¬prefixed)) ∧
    Pep440Means v (['>', '='] ++ a ++ [',', ' ', '<'] ++ b) (order va ≠ .lt ∧ below vb) ∧
    Pep440Means v (['=', '='] ++ a ++ [' ', '|', '|', ' ', '=', '='] ++ b)
      (order va = .eq ∨ order vb = .eq)

/-- VORD-011, the caret and tilde requirements of Poetry: `^` allows changes that do not modify
the leftmost non-zero component, `~a.b` and `~a.b.c` allow patch changes, `~a` minor ones. -/
def pep440DocumentedPoetry : Prop :=
  ∀ (v a b c : Str) (x : Version), parseVersion v = some x → IsComponent a → IsComponent b →
      IsComponent c →
    let A := natOf a
    let B := natOf b
    let C := natOf c
    let two : Str := a ++ '.' :: b
    Pep440Within v ('^' :: a) x [A] [A + 1] ∧
    (0 < A →
      Pep440Within v ('^' :: two) x [A, B] [A + 1] ∧
      Pep440Within v ('^' :: dotted a b c) x [A, B, C] [A + 1]) ∧
    (A = 0 →
      Pep440Within v ('^' :: two) x [A, B] [0, B + 1] ∧
      (0 < B → Pep440Within v ('^' :: dotted a b c) x [A, B, C] [0, B + 1]) ∧
      (B = 0 → Pep440Within v ('^' :: dotted a b c) x [A, B, C] [0, 0, C + 1])) ∧
    Pep440Within v ('~' :: a) x [A] [A + 1] ∧
    Pep440Within v ('~' :: two) x [A, B] [A, B + 1] ∧
    Pep440Within v ('~' :: dotted a b c) x [A, B, C] [A, B + 1]

/-- VORD-011, the documented forms: the operators of PEP 440 and the requirements of Poetry. -/
def pep440DocumentedForms : Prop :=
  pep440DocumentedOperators ∧ pep440DocumentedPoetry

/-- VORD-011 is not vacuous: an accepted union with a member and a non-member. -/
theorem pep440_witness :
    ∃ r v w : Str, Pep440Accepted r ∧ Pep440.satisfies v r = true ∧
      Pep440.satisfies w r = false :=
  ⟨['^', '1', '.', '2', ' ', '|', '|', ' ', '3', '.', '*'], ['1', '.', '5'], ['2', '.', '0'],
    by unfold Pep440Accepted; decide, by decide, by decide⟩

/-- An accepted requirement that names a local version, so there is no matcher. -/
theorem pep440Local_witness :
    ∃ r : Str, Pep440Accepted r ∧ compiles r = false ∧ Pep440.satisfies ['1', '+', 'a'] r = true :=
  ⟨['=', '=', '1', '+', 'a'], by unfold Pep440Accepted; decide, by decide, by decide⟩

/-- An exclusion that applies, and a union in which the excluded version is also admitted. -/
theorem pep440Exclusion_witness :
    ∃ r s v : Str, Pep440Accepted r ∧ '|' ∉ r ∧ explicitlyExcluded v r = true ∧
      Pep440Accepted s ∧ explicitlyExcluded v s = true ∧ Pep440.satisfies v s = true :=
  ⟨['!', '=', '1'], ['!', '=', '1', ' ', '|', '|', ' ', '>', '=', '1'], ['1', '.', '0'],
    by unfold Pep440Accepted; decide, by decide, by decide, by unfold Pep440Accepted; decide,
    by decide, by decide⟩

/-- Every premise of both parts of `pep440DocumentedForms` holds for `1.0` and `2.0`, and every
form they speak of is accepted, the caret ones for a zero and a non-zero major and minor. -/
theorem pep440Documented_witness :
    ∃ (v a b : Str) (x va vb : Version), parseVersion v = some x ∧ Pep440Operand a va ∧
      Pep440Operand b vb ∧ va.pre = none ∧ va.post = none ∧ va.dev = none ∧
      va.release.length ≤ x.release.length ∧ anyPrerelease x = false ∧
      Pep440Accepted a ∧ Pep440Accepted (['=', '='] ++ a) ∧ Pep440Accepted (['!', '='] ++ a) ∧
      Pep440Accepted (['>', '='] ++ a) ∧ Pep440Accepted (['<', '='] ++ a) ∧
      Pep440Accepted ('<' :: a) ∧ Pep440Accepted ('>' :: a) ∧ Pep440Accepted (['~', '='] ++ a) ∧
      Pep440Accepted (['=', '='] ++ a ++ ['.', '*']) ∧
      Pep440Accepted (['!', '='] ++ a ++ ['.', '*']) ∧
      Pep440Accepted (['>', '='] ++ a ++ [',', ' ', '<'] ++ b) ∧
      Pep440Accepted (['=', '='] ++ a ++ [' ', '|', '|', ' ', '=', '='] ++ b) := by
  refine ⟨['1', '.', '5'], ['1', '.', '0'], ['2', '.', '0'],
    releaseOnly 0 [1, 5], releaseOnly 0 [1, 0], releaseOnly 0 [2, 0], ?_⟩
  unfold Pep440Operand Pep440Accepted
  decide

/-- The components of `pep440DocumentedPoetry` exist, and its requirements are accepted: `^` with
one to three components and a zero or non-zero major and minor, and the three `~` shapes. -/
theorem pep440DocumentedPoetry_witness :
    IsComponent ['0'] ∧ IsComponent ['1'] ∧
      ∀ r ∈ [['^', '0'], ['^', '1'], ['^', '0', '.', '1'], ['^', '1', '.', '0'],
          ['^', '0', '.', '0', '.', '1'], ['^', '0', '.', '1', '.', '0'],
          ['^', '1', '.', '0', '.', '0'], ['~', '1'], ['~', '1', '.', '0'],
          ['~', '1', '.', '0', '.', '0']],
        Pep440Accepted r := by
  unfold IsComponent Pep440Accepted
  decide

end Deps.Spec
