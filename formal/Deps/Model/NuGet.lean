import Deps.Model.Interval

/-!
# NuGet

`deps-nuget/src/{version.rs, formatter.rs}` for recognised requirements. Lowercasing is ASCII:
Rust's `str::to_lowercase` differs only on non-ASCII letters.
-/

namespace Deps.Model.NuGet

open Deps.Model

/-- ASCII lowercase. -/
def asciiLower (s : Str) : Str :=
  s.map Char.toLower

/-- One dot-separated pre-release identifier. -/
inductive Ident where
  /-- Digits that fit `u64`. -/
  | num (value : Nat)
  /-- Anything else, lowercased. -/
  | alpha (text : Str)
  deriving DecidableEq, Repr

/-- A parsed version. -/
structure Version where
  /-- Major, zero when unparsable. -/
  major : Nat
  /-- Minor. -/
  minor : Nat
  /-- Patch. -/
  patch : Nat
  /-- Fourth component. -/
  revision : Nat
  /-- Pre-release identifiers, empty for a release. -/
  pre : List Ident
  deriving DecidableEq, Repr

/-- `PrereleaseSegment::parse`, with the lowercasing as a parameter. -/
def ident (lower : Str → Str) (s : Str) : Ident :=
  match parseU64 s with
  | some n => .num n
  | none => .alpha (lower s)

/-- `ParsedVersion::parse`. -/
def parseWith (lower : Str → Str) (v : Str) : Version :=
  let text := (trim v).takeWhile (· != '+')
  let (core, pre) :=
    match splitOnce '-' text with
    | some (core, pre) => (core, some pre)
    | none => (text, none)
  let parts := (splitOnP (· == '.') core).map fun s => (parseU64 s).getD 0
  { major := parts.getD 0 0
    minor := parts.getD 1 0
    patch := parts.getD 2 0
    revision := parts.getD 3 0
    pre := match pre with
      | some p => (splitOnP (· == '.') p).map (ident lower)
      | none => [] }

/-- Numbers below text. -/
def cmpIdent : Ident → Ident → Ordering
  | .num a, .num b => compare a b
  | .alpha a, .alpha b => cmpStr a b
  | .num _, .alpha _ => .lt
  | .alpha _, .num _ => .gt

/-- A release is above every pre-release of the same core. -/
def cmpPre : List Ident → List Ident → Ordering
  | [], [] => .eq
  | [], _ :: _ => .gt
  | _ :: _, [] => .lt
  | a, b => lexCmp cmpIdent a b

/-- `compare_parsed`. -/
def cmpVersion (a b : Version) : Ordering :=
  (compare a.major b.major).then <| (compare a.minor b.minor).then <|
    (compare a.patch b.patch).then <| (compare a.revision b.revision).then <| cmpPre a.pre b.pre

/-- `compare_versions` for any lowercasing. -/
def compareVersionsWith (lower : Str → Str) (a b : Str) : Ordering :=
  cmpVersion (parseWith lower a) (parseWith lower b)

/-- `ParsedVersion::parse` with ASCII lowercasing. -/
def parse : Str → Version :=
  parseWith asciiLower

/-- `compare_versions`. -/
def compareVersions : Str → Str → Ordering :=
  compareVersionsWith asciiLower

/-- Non-empty dot-separated `[0-9A-Za-z-]` identifiers. -/
def identifiersOk (s : Str) : Bool :=
  (splitOnP (· == '.') s).all fun id => !id.isEmpty && id.all fun c => c.isAlphanum || c == '-'

/-- `is_strict_version`. -/
def isStrict (v : Str) : Bool :=
  let (rest, metadata) :=
    match splitOnce '+' v with
    | some (rest, m) => (rest, some m)
    | none => (v, none)
  let (core, pre) :=
    match splitOnce '-' rest with
    | some (core, p) => (core, some p)
    | none => (rest, none)
  let parts := splitOnP (· == '.') core
  decide (parts.length ≤ 4) && parts.all (fun s => (parseU64 s).isSome) &&
    pre.all identifiersOk && metadata.all identifiersOk

/-- `try_compare_versions`. -/
def tryCompare (a b : Str) : Option Ordering :=
  if isStrict a && isStrict b then some (compareVersions a b) else none

/-- `major_star_floor`: `1*` is the floor `10`. -/
def majorStarFloor (r : Str) : Option Str :=
  match stripLast '*' (trim r) with
  | some major =>
    if isNumeric major && isStrict (major ++ ['0']) then some (major ++ ['0']) else none
  | none => none

/-- `is_floating`. -/
def isFloating (r : Str) : Bool :=
  r.contains '*' && (majorStarFloor r).isNone

/-- `parse_range`: a bare version is an inclusive floor. -/
def parseRange (r : Str) : Option Range :=
  match trim r with
  | [] => none
  | first :: rest =>
    let range := first :: rest
    if first != '[' && first != '(' then
      rangeFromEdges compareVersions (.incl ((majorStarFloor range).getD range)) .open
    else parseInterval compareVersions range

/-- A floating version. -/
structure Float where
  /-- Number of leading components pinned to `floor`. -/
  fixed : Nat
  /-- `none` admits releases only; a label also admits pre-releases with that prefix. -/
  label : Option Str
  /-- Inclusive lower bound. -/
  floor : Str
  deriving DecidableEq, Repr

/-- `float_pattern`. -/
def floatPattern (fixed : Nat) (label : Option Str) (floor : Str) : Option Float :=
  if decide (fixed ≤ 4) && isStrict floor then
    some { fixed, label := label.map asciiLower, floor }
  else none

/-- `complete_label`. -/
def completeLabel (label : Str) : Str :=
  if label.isEmpty || label.getLast? == some '.' then label ++ ['0'] else label

/-- `parse_float`. -/
def parseFloat (r : Str) : Option Float :=
  let pattern := trim r
  if pattern == ['*'] then floatPattern 0 none ['0', '.', '0', '.', '0']
  else if pattern == ['*', '-', '*'] then
    floatPattern 0 (some []) ['0', '.', '0', '.', '0', '-', '0']
  else
    match stripLast '*' pattern with
    | none => none
    | some body =>
      if pattern.contains '+' then none
      else
        match splitOnce '*' body with
        | some (numeric, label) =>
          match label with
          | '-' :: label =>
            if numeric.contains '-' then none
            else
              let stable := numeric ++ ['0']
              floatPattern ((splitOnP (· == '.') stable).length - 1) (some label)
                (stable ++ '-' :: completeLabel label)
          | _ => none
        | none =>
          match splitOnce '-' body with
          | none =>
            let floor := body ++ ['0']
            let fixed := (splitOnP (· == '.') floor).length - 1
            if fixed == 0 then none else floatPattern fixed none floor
          | some (numeric, label) =>
            floatPattern 4 (some label) (numeric ++ '-' :: completeLabel label)

/-- The four numeric components. -/
def core (v : Version) : List Nat :=
  [v.major, v.minor, v.patch, v.revision]

/-- `prerelease_label_starts_with`, on the text as written. -/
def labelStartsWith (v label : Str) : Bool :=
  match splitOnce '-' v with
  | some (_, pre) => label.isPrefixOf (asciiLower (pre.takeWhile (· != '+')))
  | none => false

/-- `float_matches`. -/
def floatMatches (v : Str) (p : Float) : Bool :=
  let parsed := parse v
  let floor := parse p.floor
  (parsed.pre.isEmpty || p.label.any (labelStartsWith v)) &&
    (core parsed).take p.fixed == (core floor).take p.fixed &&
    cmpVersion parsed floor != .lt

/-- One step of `highest_float_match`: only a strictly higher candidate replaces the best. -/
def higher (p : Float) (best : Option Str) (v : Str) : Option Str :=
  if floatMatches v p then
    match best with
    | some b => if compareVersions v b == .gt then some v else best
    | none => some v
  else best

/-- `resolve_float`. -/
def resolveFloat (versions : List Str) (pattern : Str) : Option Str :=
  match parseFloat pattern with
  | some p => versions.foldl (higher p) none
  | none => none

/-- Whether `NuGetFormatter::recognise_requirement` accepts the text. -/
def recognised (r : Str) : Bool :=
  isNumericLedVersion (trim r) || countIntervals isNumericLedVersion (trim r) == some 1

/-- `version_satisfies_requirement`. -/
def satisfies (v r : Str) : Bool :=
  if isFloating r then (parseFloat r).any (floatMatches v)
  else (parseRange r).any (rangeContains compareVersions v)

/-- `compile_requirement(r).matches(v)`; `none` when nothing is compiled. -/
def compiledMatches (v r : Str) : Option Bool :=
  if isFloating r then (parseFloat r).map (floatMatches v)
  else (parseRange r).map (rangeContains compareVersions v)

/-- `inclusive_lower_bound_equals`. -/
def lowerBoundEquals (r v : Str) : Bool :=
  match parseRange r with
  | some (.exact t) => compareVersions t v == .eq
  | some (.interval (.incl b) _) => compareVersions b v == .eq
  | _ => false

/-- `requirement_already_resolves_to`. -/
def alreadyResolvesTo (v r : Str) : Bool :=
  if isFloating r then compiledMatches v r == some true else lowerBoundEquals r v

/-- The bound of a lower-bound-only interval. -/
def floorOf (r : Str) : Option Str :=
  match parseRange r with
  | some (.interval (.incl b) .open) => some b
  | some (.interval (.excl b) .open) => some b
  | _ => none

/-- `is_requirement_up_to_date`. -/
def upToDate (r latest : Str) : Bool :=
  if isFloating r then satisfies latest r
  else
    match floorOf r with
    | some b => compareVersions b latest != .lt
    | none => satisfies latest r

end Deps.Model.NuGet
