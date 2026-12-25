import Deps.Model.Swift
import Deps.Spec.Order
import Deps.Spec.Heuristic

/-!
# Swift statements (VORD-010 and VORD-012)
-/

namespace Deps.Spec

open Deps.Model Deps.Model.Semver

/-- The version texts that `SwiftFormatter::compare_versions` parses. -/
abbrev SwiftVersionText := {s : Str // (Swift.parseTag s).isSome = true}

/-- VORD-010: the formatter answers nothing exactly when a side does not parse, is a total
preorder on the versions it parses, and reads one leading `v` as no `v`. -/
def swiftTotalPreorder : Prop :=
  (∀ a b : Str, Swift.tryCompare a b = none ↔
      Swift.parseTag a = none ∨ Swift.parseTag b = none) ∧
    IsTotalPreorder (fun a b : SwiftVersionText => (Swift.tryCompare a.val b.val).getD .eq) ∧
    (∀ a b : Str, a.head? ≠ some 'v' → Swift.tryCompare ('v' :: a) b = Swift.tryCompare a b)

/-- The components of `v` against the components the comparator writes; the rest is not read. -/
def swiftCoreCmp (v : Version) (c : Swift.Comparator) : Ordering :=
  (compare v.major c.major).then <|
    match c.minor with
    | none => .eq
    | some minor =>
      (compare v.minor minor).then <|
        match c.patch with
        | none => .eq
        | some patch => compare v.patch patch

/-- The set one comparator denotes, apart from the pre-release rule. `<` and `>` without a patch
number compare the written components only, and `=` and `~` then take the releases that start
with them. `^` keeps the leftmost non-zero component; written without a patch number it does not
look at the pre-release. -/
def InSwiftComparator (v : Version) (c : Swift.Comparator) : Prop :=
  let floor : Version := ⟨c.major, c.minor.getD 0, c.patch.getD 0, c.pre, []⟩
  let core := swiftCoreCmp v c
  let exactly := core = .eq ∧ v.pre = c.pre
  let above := core = .gt ∨ (c.patch.isSome = true ∧ core = .eq ∧ cmpPre v.pre c.pre = .gt)
  let below := core = .lt ∨ (c.patch.isSome = true ∧ core = .eq ∧ cmpPre v.pre c.pre = .lt)
  match c.op with
  | .exact | .wildcard => exactly
  | .greater => above
  | .greaterEq => exactly ∨ above
  | .less => below
  | .lessEq => exactly ∨ below
  | .tilde =>
    match c.patch with
    | some _ => v.major = c.major ∧ c.minor = some v.minor ∧ cmpVersion v floor ≠ .lt
    | none => exactly
  | .caret =>
    match c.minor, c.patch with
    | none, _ => v.major = c.major
    | some minor, none =>
      v.major = c.major ∧ minor ≤ v.minor ∧ (c.major = 0 → v.minor = minor)
    | some minor, some patch =>
      v.major = c.major ∧ (c.major = 0 → v.minor = minor ∧ (minor = 0 → v.patch = patch)) ∧
        cmpVersion v floor ≠ .lt

/-- The comparator is a pre-release of the version's own three components. -/
def SwiftOptsIn (v : Version) (c : Swift.Comparator) : Prop :=
  c.pre ≠ [] ∧ c.major = v.major ∧ c.minor = some v.minor ∧ c.patch = some v.patch

/-- The set a requirement denotes: every comparator, and a pre-release only if one opts in. -/
def SwiftAdmits (comparators : List Swift.Comparator) (v : Version) : Prop :=
  (∀ c ∈ comparators, InSwiftComparator v c) ∧
    (v.pre = [] ∨ ∃ c ∈ comparators, SwiftOptsIn v c)

/-- The premise of VORD-010: recognised and within the length cap. -/
def SwiftAccepted (r : Str) : Prop :=
  Swift.recognised r = true ∧ isBounded r = true

/-- VORD-010: `satisfies` and the matcher are membership in the denoted set of at most 32
comparators; the matcher answers nothing for a text that is not a version, and a `v`-prefixed
text satisfies nothing. -/
def swiftDenotation : Prop :=
  ∀ r : Str, SwiftAccepted r →
    ∃ comparators, Swift.parseReq r = some comparators ∧ comparators.length ≤ 32 ∧
      Swift.compiles r = true ∧ ∀ text : Str,
        (Swift.satisfies text r = true ↔
          ∃ v, Semver.parse text = some v ∧ SwiftAdmits comparators v) ∧
        Swift.compiledMatches text r = (Semver.parse text).map (fun _ => Swift.satisfies text r) ∧
        Swift.satisfies ('v' :: text) r = false ∧
        Swift.compiledMatches ('v' :: text) r = none

/-- VORD-010 is not vacuous: `>=1.0.0, <2.0.0` admits `1.5.0` and rejects `2.0.0-a`. -/
theorem swift_witness :
    ∃ r v w : Str, SwiftAccepted r ∧
      Swift.satisfies v r = true ∧ Swift.satisfies w r = false :=
  ⟨['>', '=', '1', '.', '0', '.', '0', ',', ' ', '<', '2', '.', '0', '.', '0'],
    ['1', '.', '5', '.', '0'], ['2', '.', '0', '.', '0', '-', 'a'],
    by unfold SwiftAccepted; decide, by decide, by decide⟩

/-- The order premise is reachable: two parsed versions are ordered, and `1.0` is not parsed. -/
theorem swiftOrder_witness :
    ∃ a b c : Str, Swift.tryCompare a b = some .lt ∧ Swift.tryCompare c a = none :=
  ⟨['v', '1', '.', '0', '.', '0'], ['1', '.', '0', '.', '1'], ['1', '.', '0'],
    by decide, by decide⟩

/-- A version component as `semver` reads one: digits below `2^64` without a leading zero. -/
def IsSwiftNumber (s : Str) : Prop :=
  isNumeric s = true ∧ natOf s < 18446744073709551616 ∧ (s.head? = some '0' → s = ['0'])

/-- A release `major.minor.patch`, by its component texts. -/
structure SwiftRelease where
  /-- The first component. -/
  major : Str
  /-- The second component. -/
  minor : Str
  /-- The third component. -/
  patch : Str

/-- Every component is a version number. -/
def SwiftRelease.Valid (r : SwiftRelease) : Prop :=
  IsSwiftNumber r.major ∧ IsSwiftNumber r.minor ∧ IsSwiftNumber r.patch

/-- The written version. -/
def SwiftRelease.text (r : SwiftRelease) : Str :=
  dotted r.major r.minor r.patch

/-- The values of the components. -/
def SwiftRelease.triple (r : SwiftRelease) : Heuristic.Triple :=
  ⟨natOf r.major, natOf r.minor, natOf r.patch⟩

/-- VORD-010, the `Package.swift` forms as SwiftPM's `PackageDescription` defines them, for
release versions: `from:` and `.upToNextMajor` stop before the next major, `.upToNextMinor`
before the next minor, `..<` excludes and `...` includes its upper bound, `exact:` is equality.
`.upToNextMinor` of a minor of `2^64 - 1` has no next minor and is not covered. -/
def swiftDocumentedForms : Prop :=
  ∀ a b x : SwiftRelease, a.Valid → b.Valid → x.Valid →
    let Holds (form : Swift.BoundForm) : Prop :=
      Swift.satisfies x.text (Swift.boundRequirement form a.text b.text) = true
    let atLeast := Heuristic.cmpTriple x.triple a.triple ≠ .lt
    (Holds .from_ ↔ atLeast ∧ x.triple.major < a.triple.major + 1) ∧
    (Holds .upToNextMajor ↔ atLeast ∧ x.triple.major < a.triple.major + 1) ∧
    (a.triple.minor + 1 < 18446744073709551616 →
      (Holds .upToNextMinor ↔
        atLeast ∧ Heuristic.cmpTriple x.triple ⟨a.triple.major, a.triple.minor + 1, 0⟩ = .lt)) ∧
    (Holds .exact ↔ x.triple = a.triple) ∧
    (Holds .halfOpen ↔ atLeast ∧ Heuristic.cmpTriple x.triple b.triple = .lt) ∧
    (Holds .closed ↔ atLeast ∧ Heuristic.cmpTriple x.triple b.triple ≠ .gt)

/-- Every premise of `swiftDocumentedForms` holds for `1.0.0`, `2.0.0` and `1.5.0`. -/
theorem swiftDocumented_witness :
    ∃ a b x : SwiftRelease, a.Valid ∧ b.Valid ∧ x.Valid ∧
      a.triple.minor + 1 < 18446744073709551616 ∧
      Swift.satisfies x.text (Swift.boundRequirement .halfOpen a.text b.text) = true :=
  ⟨⟨['1'], ['0'], ['0']⟩, ⟨['2'], ['0'], ['0']⟩, ⟨['1'], ['5'], ['0']⟩,
    by unfold SwiftRelease.Valid IsSwiftNumber; decide,
    by unfold SwiftRelease.Valid IsSwiftNumber; decide,
    by unfold SwiftRelease.Valid IsSwiftNumber; decide, by decide, by decide⟩

/-- The text of a `Package.swift` literal before its first `.`, `str::split`'s first piece. -/
def swiftMajorText (version : Str) : Str :=
  version.takeWhile (· != '.')

/-- The second piece of a `Package.swift` literal; `0` when there is no `.`. -/
def swiftMinorText (version : Str) : Str :=
  match version.dropWhile (· != '.') with
  | [] => ['0']
  | _ :: rest => swiftMajorText rest

/-- VORD-012: `next_major` is nothing exactly when the major does not parse or is `2^64 - 1`,
and otherwise is the major plus one, below `2^64`. -/
def swiftNextMajorNoOverflow : Prop :=
  ∀ version : Str,
    let major := Heuristic.parseU64Plus (swiftMajorText version)
    (Swift.nextMajor version = none ↔ major = none ∨ major = some 18446744073709551615) ∧
    ∀ bound, Swift.nextMajor version = some bound →
      ∃ component, major = some component ∧ bound = component + 1 ∧
        bound < 18446744073709551616

/-- VORD-012: `next_minor` is nothing exactly when the major does not parse, the minor does not
parse or the minor is `2^64 - 1`, and otherwise writes `major.(minor + 1).0` below `2^64`. -/
def swiftNextMinorNoOverflow : Prop :=
  ∀ major minor : Str,
    let first := Heuristic.parseU64Plus major
    let second := Heuristic.parseU64Plus minor
    (Swift.nextMinor major minor = none ↔
      first = none ∨ second = none ∨ second = some 18446744073709551615) ∧
    ∀ upper, Swift.nextMinor major minor = some upper →
      ∃ M m, first = some M ∧ second = some m ∧ m + 1 < 18446744073709551616 ∧
        upper = (toString M).toList ++ '.' :: (toString (m + 1)).toList ++ ".0".toList

/-- VORD-012: `from:`, `.upToNextMajor` and `.upToNextMinor` write `>=lower`, followed by an
upper bound only when there is one. -/
def swiftBoundRequirement : Prop :=
  ∀ lower ignored : Str,
    let floor := ">=".toList ++ lower
    let major := Heuristic.parseU64Plus (swiftMajorText lower)
    (∀ form, form = Swift.BoundForm.from_ ∨ form = .upToNextMajor →
      (Swift.nextMajor lower = none → Swift.boundRequirement form lower ignored = floor) ∧
      ∀ bound, Swift.nextMajor lower = some bound →
        major.map (· + 1) = some bound ∧
        Swift.boundRequirement form lower ignored =
          floor ++ ", <".toList ++ (toString bound).toList ++ ".0.0".toList) ∧
    (Swift.nextMinor (swiftMajorText lower) (swiftMinorText lower) = none →
      Swift.boundRequirement .upToNextMinor lower ignored = floor) ∧
    ∀ upper, Swift.nextMinor (swiftMajorText lower) (swiftMinorText lower) = some upper →
      Swift.boundRequirement .upToNextMinor lower ignored = floor ++ ", <".toList ++ upper

/-- VORD-012 is not vacuous: both functions have a bound for `1` and none at `2^64 - 1`. -/
theorem swiftNoOverflow_witness :
    let max : Str :=
      ['1', '8', '4', '4', '6', '7', '4', '4', '0', '7', '3', '7', '0', '9', '5', '5', '1', '6',
        '1', '5']
    Swift.nextMajor ['1'] = some 2 ∧ Swift.nextMajor max = none ∧
      (Swift.nextMinor ['1'] ['1']).isSome = true ∧ Swift.nextMinor ['1'] max = none := by
  decide

end Deps.Spec
