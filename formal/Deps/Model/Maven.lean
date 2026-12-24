import Deps.Model.Interval

/-!
# Maven

`deps-maven/src/{version.rs, range.rs, formatter.rs}` for recognised requirements. Placeholder
detection is not modelled: a recognised requirement cannot contain one.
-/

namespace Deps.Model.Maven

open Deps.Model

/-- A run of digits or of other characters inside a qualifier segment. -/
inductive Run where
  /-- Non-digits. -/
  | alpha (text : Str)
  /-- ASCII digits. -/
  | digits (text : Str)
  deriving DecidableEq, Repr

/-- `tokenize_qualifier`. -/
def tokenize : Str → List Run
  | [] => []
  | c :: cs =>
    match c.isDigit, tokenize cs with
    | true, .digits r :: rest => .digits (c :: r) :: rest
    | true, rest => .digits [c] :: rest
    | false, .alpha r :: rest => .alpha (c :: r) :: rest
    | false, rest => .alpha [c] :: rest

/-- `normalize_qualifier`. -/
def normalize (prefix_ : Str) (hasNumericSuffix : Bool) : Str :=
  let lower := prefix_.map Char.toLower
  if hasNumericSuffix && lower == ['a'] then ['a', 'l', 'p', 'h', 'a']
  else if hasNumericSuffix && lower == ['b'] then ['b', 'e', 't', 'a']
  else if hasNumericSuffix && lower == ['m'] then
    ['m', 'i', 'l', 'e', 's', 't', 'o', 'n', 'e']
  else if lower == ['c', 'r'] then ['r', 'c']
  else if lower == ['g', 'a'] || lower == ['f', 'i', 'n', 'a', 'l'] ||
      lower == ['r', 'e', 'l', 'e', 'a', 's', 'e'] then []
  else lower

/-- `qualifier_rank`. -/
def rank (q : Str) : Nat :=
  if q == ['a', 'l', 'p', 'h', 'a'] then 0
  else if q == ['b', 'e', 't', 'a'] then 1
  else if q == ['m', 'i', 'l', 'e', 's', 't', 'o', 'n', 'e'] then 2
  else if q == ['r', 'c'] then 3
  else if q == ['s', 'n', 'a', 'p', 's', 'h', 'o', 't'] then 4
  else if q == [] then 5
  else if q == ['s', 'p'] then 6
  else 7

/-- What a qualifier token compares as. -/
inductive Key where
  /-- A normalized qualifier name. -/
  | name (text : Str)
  /-- A digit run by value. -/
  | num (value : Nat)
  deriving DecidableEq, Repr

/-- The keys of a token list; a name is normalized with a one-token lookahead. -/
def keys : List Run → List Key
  | [] => []
  | .digits d :: rest => .num (natOf d) :: keys rest
  | .alpha a :: rest =>
    let numericSuffix :=
      match rest with
      | .digits _ :: _ => true
      | _ => false
    .name (normalize a numericSuffix) :: keys rest

/-- Names by rank then text; every name is below every number. -/
def cmpKey : Key → Key → Ordering
  | .name a, .name b => (compare (rank a) (rank b)).then (cmpStr a b)
  | .num a, .num b => compare a b
  | .num _, .name _ => .gt
  | .name _, .num _ => .lt

/-- One dot- or dash-separated segment. -/
inductive Seg where
  /-- All ASCII digits. -/
  | num (value : Nat)
  /-- Anything else, the empty padding segment included. -/
  | qual (tokens : List Key)
  deriving DecidableEq, Repr

/-- Classifies a segment. -/
def seg (s : Str) : Seg :=
  if isNumeric s then .num (natOf s) else .qual (keys (tokenize s))

/-- The padding segment `""`. -/
def release : Seg := .qual []

/-- `compare_segment`. -/
def cmpSeg : Seg → Seg → Ordering
  | .num a, .num b => compare a b
  | .num _, .qual _ => .gt
  | .qual _, .num _ => .lt
  | .qual a, .qual b => padCmp cmpKey (.name []) a b

/-- `split_version`, classified. -/
def segments (v : Str) : List Seg :=
  ((splitOnP (fun c => c == '.' || c == '-') v).filter fun s => !s.isEmpty).map seg

/-- `compare_versions`. -/
def compareVersions (a b : Str) : Ordering :=
  padCmp cmpSeg release (segments a) (segments b)

/-- A segment the other version does not have, in `compare_segment_for_range`. -/
def excess (s : Seg) : Ordering :=
  if s == .num 0 then .eq else cmpSeg s release

/-- The segment loop of `compare_versions_for_range`. -/
def rangeSegments : List Seg → List Seg → Ordering
  | [], bs => bs.foldr (fun b acc => (excess b).swap.then acc) .eq
  | a :: as, [] => (excess a).then (as.foldr (fun x acc => (excess x).then acc) .eq)
  | a :: as, b :: bs => (cmpSeg a b).then (rangeSegments as bs)

/-- `compare_versions_for_range`. -/
def compareForRange (a b : Str) : Ordering :=
  rangeSegments (segments a) (segments b)

/-- `try_compare_versions`. -/
def tryCompare (a b : Str) : Option Ordering :=
  if compareVersions a b == compareForRange a b then some (compareVersions a b) else none

/-- `range::is_range`. -/
def isRange (r : Str) : Bool :=
  match trimStart r with
  | c :: _ => c == '[' || c == '('
  | [] => false

/-- `split_top_level`; `current` is the reversed member being read. -/
def splitTopLevel : Int → Str → Str → List Str
  | _, current, [] => [current.reverse]
  | depth, current, c :: cs =>
    if c == '[' || c == '(' then splitTopLevel (depth + 1) (c :: current) cs
    else if c == ']' || c == ')' then splitTopLevel (depth - 1) (c :: current) cs
    else if c == ',' && depth == 0 then current.reverse :: splitTopLevel depth [] cs
    else splitTopLevel depth (c :: current) cs

/-- `range::parse_range`: a union of intervals. -/
def parseRange (r : Str) : Option (List Range) :=
  (splitTopLevel 0 [] (trim r)).mapM (parseInterval compareForRange)

/-- `range::satisfies`. -/
def rangeSatisfies (v r : Str) : Bool :=
  match parseRange r with
  | some ranges => ranges.any (rangeContains compareForRange v)
  | none => false

/-- A `-SNAPSHOT` pin. -/
def isSnapshot (r : Str) : Bool :=
  ['-', 'S', 'N', 'A', 'P', 'S', 'H', 'O', 'T'].isSuffixOf r

/-- A deployed snapshot, `1.0-20260101.120000-1`. -/
def isTimestampedSnapshot (r : Str) : Bool :=
  match (splitOnP (· == '-') r).reverse with
  | build :: stamp :: _ :: _ =>
    isNumeric build &&
      match splitOnce '.' stamp with
      | some (date, time) =>
        date.length == 8 && date.all Char.isDigit && time.length == 6 && time.all Char.isDigit
      | none => false
  | _ => false

/-- Whether `MavenFormatter::recognise_requirement` accepts the text. -/
def recognised (r : Str) : Bool :=
  isNamedVersion (trim r) || (countIntervals isNamedVersion (trim r)).isSome

/-- `version_satisfies_requirement`: a bare version is a literal match. -/
def satisfies (v r : Str) : Bool :=
  if isRange r then rangeSatisfies v r else v == r

/-- `compile_requirement(r).matches(v)`; `none` when nothing is compiled. -/
def compiledMatches (v r : Str) : Option Bool :=
  if isRange r && (parseRange r).isNone then none
  else if r == ['L', 'A', 'T', 'E', 'S', 'T'] || r == ['R', 'E', 'L', 'E', 'A', 'S', 'E'] ||
      isSnapshot r || isTimestampedSnapshot r then some true
  else if isRange r then some (rangeSatisfies v r)
  else some (compareForRange v r == .eq)

/-- `requirement_already_resolves_to`. -/
def alreadyResolvesTo (v r : Str) : Bool :=
  compiledMatches v r == some true

/-- `is_requirement_up_to_date`: no recognised Maven text takes the caret heuristic. -/
def upToDate (r latest : Str) : Bool :=
  satisfies latest r

end Deps.Model.Maven
