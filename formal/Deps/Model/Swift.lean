import Deps.Model.Semver
import Deps.Model.Heuristic
import Deps.Model.Placeholder

/-!
# Swift (VORD-010 and VORD-012)

`deps-swift/src/{formatter.rs, parser.rs}` and `semver` 1.0.28: versions are `Deps.Model.Semver`,
`VersionReq` parsing and matching are here.
-/

namespace Deps.Model.Swift

open Deps.Model

/-- `semver::Op`. -/
inductive Op where
  /-- `=` -/
  | exact
  /-- `>` -/
  | greater
  /-- `>=` -/
  | greaterEq
  /-- `<` -/
  | less
  /-- `<=` -/
  | lessEq
  /-- `~` -/
  | tilde
  /-- `^`, and no operator. -/
  | caret
  /-- No operator and a wildcard component. -/
  | wildcard
  deriving DecidableEq, Repr

/-- `semver::Comparator`. -/
structure Comparator where
  /-- The operator. -/
  op : Op
  /-- The first component. -/
  major : Nat
  /-- The second component, if written as a number. -/
  minor : Option Nat
  /-- The third component, if written as a number. -/
  patch : Option Nat
  /-- The pre-release identifiers; empty for none. -/
  pre : List Str
  deriving DecidableEq, Repr

/-- `trim_start_matches(' ')`: only the ASCII space, unlike `str::trim_start`. -/
def skipSpaces (s : Str) : Str :=
  s.dropWhile (· == ' ')

/-- A wildcard component. -/
def isWildcardChar (c : Char) : Bool :=
  c == '*' || c == 'x' || c == 'X'

/-- The written operator and the text after it; `none` when there is none. -/
def parseOp : Str → Option Op × Str
  | '=' :: rest => (some .exact, rest)
  | '>' :: '=' :: rest => (some .greaterEq, rest)
  | '>' :: rest => (some .greater, rest)
  | '<' :: '=' :: rest => (some .lessEq, rest)
  | '<' :: rest => (some .less, rest)
  | '~' :: rest => (some .tilde, rest)
  | '^' :: rest => (some .caret, rest)
  | s => (none, s)

/-- `numeric_identifier`: the leading digits as a component. -/
def parseNumber (s : Str) : Option (Nat × Str) :=
  (Semver.numericIdentifier (s.takeWhile Char.isDigit)).map fun n => (n, s.dropWhile Char.isDigit)

/-- A minor or patch position: the number if one is written, and whether it is a wildcard. -/
def parsePart : Str → Option (Option Nat × Bool × Str)
  | '.' :: c :: rest =>
    if isWildcardChar c then some (none, true, rest)
    else (parseNumber (c :: rest)).map fun (n, r) => (some n, false, r)
  | '.' :: rest => (parseNumber rest).map fun (n, r) => (some n, false, r)
  | s => some (none, false, s)

/-- A character that `identifier` consumes. -/
def isRunChar (c : Char) : Bool :=
  Semver.isIdentifierChar c || c == '.'

/-- The dot-separated identifiers after `-` or `+`; `none` when there are none or one is invalid. -/
def parseIdentifiers (valid : Str → Bool) (s : Str) : Option (List Str × Str) :=
  let ids := splitOnP (· == '.') (s.takeWhile isRunChar)
  if ids.all valid then some (ids, s.dropWhile isRunChar) else none

/-- The pre-release of a comparator, read only after a patch number. -/
def parsePre (patch : Option Nat) : Str → Option (List Str × Str)
  | '-' :: rest =>
    if patch.isSome then parseIdentifiers Semver.isPreIdentifier rest else some ([], '-' :: rest)
  | s => some ([], s)

/-- Skips the build metadata of a comparator, read only after a patch number. -/
def skipBuild (patch : Option Nat) : Str → Option Str
  | '+' :: rest =>
    if patch.isSome then (parseIdentifiers Semver.isBuildIdentifier rest).map Prod.snd
    else some ('+' :: rest)
  | s => some s

/-- `comparator`: one comparator and the text after it and its trailing spaces. -/
def parseComparator (s : Str) : Option (Comparator × Str) := do
  let (op, text) := parseOp s
  let (major, text) ← parseNumber (skipSpaces text)
  let (minor, minorWild, text) ← parsePart text
  let (patch, patchWild, text) ← parsePart text
  -- `1.*.2` is an error, `1.*.*` is not.
  if minorWild && patch.isSome then none
  else
    let (pre, text) ← parsePre patch text
    let text ← skipBuild patch text
    let op := op.getD (if minorWild || patchWild then .wildcard else .caret)
    some (⟨op, major, minor, patch, pre⟩, skipSpaces text)

/-- `version_req`: comma-separated comparators, at most `fuel` of them. -/
def parseComparators : Nat → Str → Option (List Comparator)
  | 0, _ => none
  | fuel + 1, s =>
    match parseComparator s with
    | some (c, []) => some [c]
    | some (c, ',' :: rest) => (parseComparators fuel (skipSpaces rest)).map (c :: ·)
    | _ => none

/-- `MAX_COMPARATORS` of `semver`. -/
def maxComparators : Nat := 32

/-- `VersionReq::parse`; a lone wildcard is the empty list. -/
def parseReq (s : Str) : Option (List Comparator) :=
  match skipSpaces s with
  | [] => none
  | c :: rest =>
    if isWildcardChar c then if (skipSpaces rest).isEmpty then some [] else none
    else parseComparators maxComparators (c :: rest)

/-- `matches_exact`: the written components and the pre-release are equal. -/
def matchesExact (c : Comparator) (v : Semver.Version) : Bool :=
  v.major == c.major && c.minor.all (v.minor == ·) && c.patch.all (v.patch == ·) && v.pre == c.pre

/-- `matches_greater`: above every version the written components cover. -/
def matchesGreater (c : Comparator) (v : Semver.Version) : Bool :=
  if v.major != c.major then decide (c.major < v.major)
  else
    match c.minor with
    | none => false
    | some minor =>
      if v.minor != minor then decide (minor < v.minor)
      else
        match c.patch with
        | none => false
        | some patch =>
          if v.patch != patch then decide (patch < v.patch)
          else Semver.cmpPre v.pre c.pre == .gt

/-- `matches_less`: below every version the written components cover. -/
def matchesLess (c : Comparator) (v : Semver.Version) : Bool :=
  if v.major != c.major then decide (v.major < c.major)
  else
    match c.minor with
    | none => false
    | some minor =>
      if v.minor != minor then decide (v.minor < minor)
      else
        match c.patch with
        | none => false
        | some patch =>
          if v.patch != patch then decide (v.patch < patch)
          else Semver.cmpPre v.pre c.pre == .lt

/-- `matches_tilde`. -/
def matchesTilde (c : Comparator) (v : Semver.Version) : Bool :=
  if v.major != c.major then false
  else if !(c.minor.all (v.minor == ·)) then false
  else
    match c.patch with
    | some patch =>
      if v.patch != patch then decide (patch < v.patch) else Semver.cmpPre v.pre c.pre != .lt
    | none => Semver.cmpPre v.pre c.pre != .lt

/-- `matches_caret`. -/
def matchesCaret (c : Comparator) (v : Semver.Version) : Bool :=
  if v.major != c.major then false
  else
    match c.minor with
    | none => true
    | some minor =>
      match c.patch with
      | none => if 0 < c.major then decide (minor ≤ v.minor) else v.minor == minor
      | some patch =>
        let preFits := Semver.cmpPre v.pre c.pre != .lt
        if 0 < c.major then
          if v.minor != minor then decide (minor < v.minor)
          else if v.patch != patch then decide (patch < v.patch)
          else preFits
        else if 0 < minor then
          if v.minor != minor then false
          else if v.patch != patch then decide (patch < v.patch)
          else preFits
        else if v.minor != minor || v.patch != patch then false
        else preFits

/-- `matches_impl`: one comparator, without the pre-release rule. -/
def matchesImpl (c : Comparator) (v : Semver.Version) : Bool :=
  match c.op with
  | .exact | .wildcard => matchesExact c v
  | .greater => matchesGreater c v
  | .greaterEq => matchesExact c v || matchesGreater c v
  | .less => matchesLess c v
  | .lessEq => matchesExact c v || matchesLess c v
  | .tilde => matchesTilde c v
  | .caret => matchesCaret c v

/-- `pre_is_compatible`: the comparator names a pre-release of the version's own triple. -/
def preCompatible (c : Comparator) (v : Semver.Version) : Bool :=
  c.major == v.major && c.minor == some v.minor && c.patch == some v.patch && !c.pre.isEmpty

/-- `VersionReq::matches`: a pre-release needs a comparator that opts into its triple. -/
def matchesReq (req : List Comparator) (v : Semver.Version) : Bool :=
  req.all (matchesImpl · v) && (v.pre.isEmpty || req.any (preCompatible · v))

/-- The version the formatter's `compare_versions` reads: one `v` is stripped. -/
def parseTag : Str → Option Semver.Version
  | 'v' :: rest => Semver.parse rest
  | s => Semver.parse s

/-- The formatter's `compare_versions`: `none` when a side does not parse or the two are not
ordered. -/
def tryCompare (a b : Str) : Option Ordering := do
  let x ← parseTag a
  let y ← parseTag b
  some (Semver.cmpVersion x y)

/-- `requirement_contains_unresolved_interpolation`: the text contains `\(`. -/
def hasInterpolation : Str → Bool
  | [] => false
  | '\\' :: '(' :: _ => true
  | _ :: cs => hasInterpolation cs

/-- `is_placeholder`: a template or interpolation placeholder rather than a version. -/
def isPlaceholder (requirement : Str) : Bool :=
  hasPlaceholder requirement || hasInterpolation requirement

/-- `recognise_requirement`. -/
def recognised (requirement : Str) : Bool :=
  !isPlaceholder requirement && (parseReq requirement).isSome

/-- `version_satisfies_requirement`: a placeholder is satisfied by any text, and the version is
parsed without stripping a `v`. -/
def satisfies (version requirement : Str) : Bool :=
  isPlaceholder requirement ||
    match Semver.parse version, parseReq requirement with
    | some v, some req => matchesReq req v
    | _, _ => false

/-- Whether `compile_requirement` returns a matcher. -/
def compiles (requirement : Str) : Bool :=
  recognised requirement

/-- The matcher's answer; `none` when there is no matcher or it cannot judge the version. -/
def compiledMatches (version requirement : Str) : Option Bool :=
  if isPlaceholder requirement then none
  else do
    let req ← parseReq requirement
    let v ← Semver.parse version
    some (matchesReq req v)

/-- `next_major`: `checked_add` of the first component. -/
def nextMajor (version : Str) : Option Nat :=
  ((splitOnP (· == '.') version).head?.bind Heuristic.parseU64Plus).bind Heuristic.increment

/-- `next_minor`: the text `major.(minor + 1).0`. -/
def nextMinor (major minor : Str) : Option Str := do
  let majorNum ← Heuristic.parseU64Plus major
  let minorNum ← (Heuristic.parseU64Plus minor).bind Heuristic.increment
  some ((toString majorNum).toList ++ '.' :: (toString minorNum).toList ++ ".0".toList)

/-- `bounded_req`: no upper clause when the bound is not representable. -/
def boundedReq (lower : Str) : Option Str → Str
  | some upper => ">=".toList ++ lower ++ ", <".toList ++ upper
  | none => ">=".toList ++ lower

/-- The `Package.swift` forms that build a requirement. -/
inductive BoundForm where
  /-- `from:` -/
  | from_
  /-- `.upToNextMajor` -/
  | upToNextMajor
  /-- `.upToNextMinor` -/
  | upToNextMinor
  /-- `exact:` -/
  | exact
  /-- `..<` -/
  | halfOpen
  /-- `...` -/
  | closed
  deriving DecidableEq, Repr

/-- The upper bound of `from:` and `.upToNextMajor`. -/
def majorBound (lower : Str) : Option Str :=
  (nextMajor lower).map fun n => (toString n).toList ++ ".0.0".toList

/-- The upper bound of `.upToNextMinor`; a missing component is `0`. -/
def minorBound (lower : Str) : Option Str :=
  let parts := splitOnP (· == '.') lower
  nextMinor (parts[0]?.getD ['0']) (parts[1]?.getD ['0'])

/-- The requirement text the parser builds; `upper` is read by the two range forms only. -/
def boundRequirement (form : BoundForm) (lower upper : Str) : Str :=
  match form with
  | .from_ | .upToNextMajor => boundedReq lower (majorBound lower)
  | .upToNextMinor => boundedReq lower (minorBound lower)
  | .exact => '=' :: lower
  | .halfOpen => ">=".toList ++ lower ++ ", <".toList ++ upper
  | .closed => ">=".toList ++ lower ++ ", <=".toList ++ upper

end Deps.Model.Swift
