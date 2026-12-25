import Deps.Model.Order
import Deps.Model.Placeholder
import Deps.Model.Heuristic

/-!
# Dart (VORD-009)

`deps-dart/src/{version.rs, formatter.rs}`, with `normalize_operator_spacing` and
`is_strict_comparator_list` of `deps-core`.
-/

namespace Deps.Model.Dart

open Deps.Model

/-- `PrereleaseIdentifier`: a build identifier has the same shape. -/
inductive Identifier where
  /-- ASCII digits below `2^64`, leading zeros allowed. -/
  | numeric (value : Nat)
  /-- Anything else. -/
  | alphaNumeric (text : Str)
  deriving DecidableEq, Repr

/-- `PrereleaseIdentifier::parse`. -/
def parseIdentifier (s : Str) : Identifier :=
  match parseU64 s with
  | some n => .numeric n
  | none => .alphaNumeric s

/-- `parse_identifiers`. -/
def parseIdentifiers (suffix : Str) : List Identifier :=
  (splitOnP (· == '.') suffix).map parseIdentifier

/-- One segment of `parse_core_parts`: its leading digit run, else `0`. -/
def corePart (segment : Str) : Nat :=
  (parseU64 (segment.takeWhile Char.isDigit)).getD 0

/-- A version as `compare_versions` reads it. -/
structure Version where
  /-- The numeric components; never empty. -/
  core : List Nat
  /-- The identifiers after the first `-`. -/
  pre : Option (List Identifier)
  /-- The identifiers after the first `+`. -/
  build : Option (List Identifier)
  deriving DecidableEq, Repr

/-- `split_version` followed by the two part parsers; every text is a version. -/
def parse (version : Str) : Version :=
  let (head, build) :=
    match splitOnce '+' version with
    | some (h, b) => (h, some b)
    | none => (version, none)
  let (core, pre) :=
    match splitOnce '-' head with
    | some (c, p) => (c, some p)
    | none => (head, none)
  ⟨(splitOnP (· == '.') core).map corePart, pre.map parseIdentifiers, build.map parseIdentifiers⟩

/-- The derived order of `PrereleaseIdentifier`: every number is below every text. -/
def cmpIdentifier : Identifier → Identifier → Ordering
  | .numeric a, .numeric b => compare a b
  | .alphaNumeric a, .alphaNumeric b => cmpStr a b
  | .numeric _, .alphaNumeric _ => .lt
  | .alphaNumeric _, .numeric _ => .gt

/-- A release is above every pre-release of the same core. -/
def cmpPre : Option (List Identifier) → Option (List Identifier) → Ordering
  | none, none => .eq
  | none, some _ => .gt
  | some _, none => .lt
  | some a, some b => lexCmp cmpIdentifier a b

/-- A version without build metadata is below one with it. -/
def cmpBuild : Option (List Identifier) → Option (List Identifier) → Ordering
  | none, none => .eq
  | none, some _ => .lt
  | some _, none => .gt
  | some a, some b => lexCmp cmpIdentifier a b

/-- The core padded with zeros, then the pre-release, then the build metadata. -/
def cmpVersion (a b : Version) : Ordering :=
  (padCmp compare 0 a.core b.core).then <| (cmpPre a.pre b.pre).then (cmpBuild a.build b.build)

/-- `compare_versions`. -/
def compareVersions (a b : Str) : Ordering :=
  cmpVersion (parse a) (parse b)

/-- `normalize_constraint`: `normalize_operator_spacing` and the join of `^` to its operand;
`afterOperator` says that `<`, `>`, `=` or `^` came last, up to whitespace. -/
def dropSpaceAfterOperator (afterOperator : Bool) : Str → Str
  | [] => []
  | c :: cs =>
    if afterOperator && isSpace c then dropSpaceAfterOperator true cs
    else c :: dropSpaceAfterOperator (c == '<' || c == '>' || c == '=' || c == '^') cs

/-- The text the comparators are read from: `normalize_constraint` of the trimmed
requirement. -/
def normalize (requirement : Str) : Str :=
  dropSpaceAfterOperator false (trim requirement)

/-- `str::split_whitespace`. -/
def splitWhitespace (s : Str) : List Str :=
  (splitOnP isSpace s).filter fun token => !token.isEmpty

/-- `matches_caret`'s components: a segment that does not start with a number below `2^64` is
dropped, so the later ones move up. -/
def caretParts (version : Str) : List Nat :=
  (splitOnP (· == '.') version).filterMap fun p => parseU64 (p.takeWhile Char.isDigit)

/-- `matches_caret`. -/
def matchesCaret (version requirement : Str) : Bool :=
  match caretParts version, caretParts requirement with
  | verMajor :: verRest, reqMajor :: reqRest =>
    compareVersions version requirement != .lt &&
      (if reqMajor == 0 then verMajor == 0 && verRest.headD 0 == reqRest.headD 0
       else verMajor == reqMajor)
  | _, _ => false

/-- `trim_start_matches` with a two-character pattern. -/
def stripRepeated (first second : Char) : Str → Str
  | a :: b :: rest =>
    if a == first && b == second then stripRepeated first second rest else a :: b :: rest
  | s => s

/-- `is_prerelease`. -/
def isPrerelease (version : Str) : Bool :=
  (parse version).pre.isSome

/-- `same_core`. -/
def sameCore (a b : Str) : Bool :=
  padCmp compare 0 (parse a).core (parse b).core == .eq

/-- A character `has_prerelease_floor_of` strips from a floor clause. -/
def isFloorOperatorChar (c : Char) : Bool :=
  c == '>' || c == '=' || c == '^'

/-- `has_prerelease_floor_of`. -/
def hasPrereleaseFloorOf (constraint maximum : Str) : Bool :=
  ((splitWhitespace constraint).filter fun clause => clause.head? != some '<').any fun clause =>
    let floor := clause.dropWhile isFloorOperatorChar
    isPrerelease floor && sameCore floor maximum

/-- `is_excluded_prerelease`. -/
def isExcludedPrerelease (version maximum constraint : Str) : Bool :=
  !isPrerelease maximum && !maximum.contains '+' && isPrerelease version &&
    sameCore version maximum && !hasPrereleaseFloorOf constraint maximum

/-- `match_single_constraint`; `constraint` is the whole conjunction. -/
def matchSingle (version constraint clause : Str) : Bool :=
  match trim clause with
  | '^' :: rest => matchesCaret version (rest.dropWhile (· == '^'))
  | '>' :: '=' :: rest => compareVersions version (trim (stripRepeated '>' '=' rest)) != .lt
  | '>' :: rest => compareVersions version (trim (rest.dropWhile (· == '>'))) == .gt
  | '<' :: '=' :: rest => compareVersions version (trim (stripRepeated '<' '=' rest)) != .gt
  | '<' :: rest =>
    let maximum := trim (rest.dropWhile (· == '<'))
    compareVersions version maximum == .lt && !isExcludedPrerelease version maximum constraint
  | exact => compareVersions version exact == .eq

/-- `version_matches_normalized_constraint`: clauses are split on any whitespace. -/
def matchesNormalized (version constraint : Str) : Bool :=
  if constraint.isEmpty || constraint == "any".toList || constraint == "*".toList then true
  else (splitWhitespace constraint).all (matchSingle version constraint)

/-- A character `ComparatorOperator::split` takes as part of the operator. -/
def isOperatorChar (c : Char) : Bool :=
  c == '<' || c == '>' || c == '=' || c == '~' || c == '^' || c == '!'

/-- The operators a pubspec constraint has, the empty one included. -/
def isDartOperator (op : Str) : Bool :=
  [[], ['<'], ['>'], ['<', '='], ['>', '='], ['^']].contains op

/-- An operand: a digit, then characters of a version without a wildcard. -/
def isOperand (s : Str) : Bool :=
  s.head?.any Char.isDigit &&
    s.all fun c => c.isAlphanum || c == '.' || c == '-' || c == '_' || c == '+'

/-- `is_strict_comparator_list` over the whitespace tokens; `detached` says that the previous
token was an operator alone. `,`, `|` and a lone `-` fail `isOperand`, so the Rust pre-checks for
them need no case. -/
def comparatorTokens (detached : Bool) : List Str → Bool
  | [] => !detached
  | token :: rest =>
    let op := token.takeWhile isOperatorChar
    let operand := token.dropWhile isOperatorChar
    isDartOperator op && (!detached || op.isEmpty) &&
      (if operand.isEmpty then comparatorTokens true rest
       else isOperand operand && comparatorTokens false rest)

/-- `recognises_bounded_requirement`. -/
def recognisedText (requirement : Str) : Bool :=
  let text := trim requirement
  text == "any".toList ||
    (!(splitWhitespace text).isEmpty && comparatorTokens false (splitWhitespace text))

/-- `recognise_requirement`. -/
def recognised (requirement : Str) : Bool :=
  isBounded requirement && !hasPlaceholder requirement && recognisedText requirement

/-- `version_satisfies_requirement`. -/
def satisfies (version requirement : Str) : Bool :=
  isBounded requirement && matchesNormalized version (normalize requirement)

/-- Whether `compile_requirement` returns a matcher. -/
def compiles (requirement : Str) : Bool :=
  isBounded requirement && !hasPlaceholder requirement

/-- The matcher's answer; `none` when there is no matcher or it cannot judge the version. -/
def compiledMatches (version requirement : Str) : Option Bool :=
  if compiles requirement then some (matchesNormalized version (normalize requirement)) else none

/-- `is_bounded_requirement_up_to_date`: the shared heuristic with pub's caret bound. -/
def upToDate (requirement latest : Str) : Bool :=
  Heuristic.upToDate .nextBreaking satisfies requirement latest

end Deps.Model.Dart
