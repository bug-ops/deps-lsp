import Deps.Model.Order
import Deps.Model.Semver
import Deps.Model.Heuristic

/-!
# Go (VORD-007)

`deps-go/src/{version.rs, formatter.rs}`, over `semver` (`Deps.Model.Semver`) and the two regex
shapes `is_pseudo_version` accepts (`regex-syntax` 0.8.12, Unicode 16). Placeholder detection is
not modelled: neither a recognised nor a canonical requirement has a character a placeholder
needs. The length cap is left to the caller, as in Phase 1.
-/

namespace Deps.Model.Go

open Deps.Model

/-- The suffix of a v2 or later module version whose module has no `go.mod`. -/
def incompatible : Str :=
  ['+', 'i', 'n', 'c', 'o', 'm', 'p', 'a', 't', 'i', 'b', 'l', 'e']

/-- The code point ranges of Unicode `Decimal_Number`, which `\d` matches. -/
def decimalRanges : List (Nat × Nat) := [
    (48, 57), (1632, 1641), (1776, 1785), (1984, 1993), (2406, 2415), (2534, 2543), (2662, 2671),
    (2790, 2799), (2918, 2927), (3046, 3055), (3174, 3183), (3302, 3311), (3430, 3439),
    (3558, 3567), (3664, 3673), (3792, 3801), (3872, 3881), (4160, 4169), (4240, 4249),
    (6112, 6121), (6160, 6169), (6470, 6479), (6608, 6617), (6784, 6793), (6800, 6809),
    (6992, 7001), (7088, 7097), (7232, 7241), (7248, 7257), (42528, 42537), (43216, 43225),
    (43264, 43273), (43472, 43481), (43504, 43513), (43600, 43609), (44016, 44025),
    (65296, 65305), (66720, 66729), (68912, 68921), (68928, 68937), (69734, 69743),
    (69872, 69881), (69942, 69951), (70096, 70105), (70384, 70393), (70736, 70745),
    (70864, 70873), (71248, 71257), (71360, 71369), (71376, 71395), (71472, 71481),
    (71904, 71913), (72016, 72025), (72688, 72697), (72784, 72793), (73040, 73049),
    (73120, 73129), (73552, 73561), (90416, 90425), (92768, 92777), (92864, 92873),
    (93008, 93017), (93552, 93561), (118000, 118009), (120782, 120831), (123200, 123209),
    (123632, 123641), (124144, 124153), (124401, 124410), (125264, 125273), (130032, 130041)]

/-- `\d`. -/
def isDecimal (c : Char) : Bool :=
  decimalRanges.any fun (low, high) => decide (low ≤ c.toNat) && decide (c.toNat ≤ high)

/-- What follows a non-empty run of `p` and one `sep`; the run never contains `sep`. -/
def dropRun (p : Char → Bool) (sep : Char) (s : Str) : Option Str :=
  if (s.takeWhile p).isEmpty then none
  else
    match s.dropWhile p with
    | c :: rest => if c == sep then some rest else none
    | [] => none

/-- `\d{14}-[A-Za-z0-9]+(\+.*)?$`; `.` does not match a newline. -/
def isStampAndRevision (s : Str) : Bool :=
  decide ((s.take 14).length = 14) && (s.take 14).all isDecimal &&
    match s.drop 14 with
    | '-' :: rest =>
      !(rest.takeWhile Char.isAlphanum).isEmpty &&
        match rest.dropWhile Char.isAlphanum with
        | [] => true
        | '+' :: build => build.all (· != '\n')
        | _ => false
    | _ => false

/-- `0\.` and the timestamp. -/
def isZeroStamp : Str → Bool
  | '0' :: '.' :: rest => isStampAndRevision rest
  | _ => false

/-- `([^+]*\.)0\.…`: `0.` after a dot that no `+` precedes. -/
def isSegmentsZeroStamp : Str → Bool
  | [] => false
  | c :: cs => c != '+' && ((c == '.' && isZeroStamp cs) || isSegmentsZeroStamp cs)

/-- `is_pseudo_version`. -/
def isPseudoVersion : Str → Bool
  | 'v' :: s =>
    match dropRun Char.isDigit '.' s with
    | none => false
    | some rest =>
      (match rest with
        | '0' :: '.' :: '0' :: '-' :: tail => isStampAndRevision tail
        | _ => false) ||
      ((dropRun isDecimal '.' rest).bind (dropRun isDecimal '-')).any fun tail =>
        isZeroStamp tail || isSegmentsZeroStamp tail
  | _ => false

/-- `str::parse::<u32>`. -/
def parseU32 (s : Str) : Option Nat :=
  (Heuristic.parseU64Plus s).filter (· < 4294967296)

/-- `base_version_from_pseudo`: the patch of a `-0.` or `-00…` pre-release is taken back by one. -/
def baseVersion (pseudo : Str) : Option Str :=
  if !isPseudoVersion pseudo then none
  else
    match splitOnP (· == '-') pseudo with
    | core :: preRelease :: _ :: _ =>
      if preRelease.head? == some '0' then
        match core with
        | 'v' :: numbers =>
          match (splitOnP (· == '.') numbers).filterMap parseU32 with
          | [major, minor, patch] =>
            if 0 < patch then
              some ('v' :: Nat.toDigits 10 major ++ '.' :: Nat.toDigits 10 minor ++
                '.' :: Nat.toDigits 10 (patch - 1))
            else some core
          | _ => some core
        | _ => none
      else some core
    | _ => none

/-- `str::replace(pattern, "")`; `skip` counts the rest of a match already found. -/
def removeAll (pattern : Str) (skip : Nat) : Str → Str
  | [] => []
  | c :: cs =>
    match skip with
    | n + 1 => removeAll pattern n cs
    | 0 =>
      if pattern.isPrefixOf (c :: cs) then removeAll pattern (pattern.length - 1) cs
      else c :: removeAll pattern 0 cs

/-- The text `compare_versions` parses for one side. -/
def comparisonText (version : Str) : Str :=
  (baseVersion version).getD (removeAll incompatible 0 (version.dropWhile (· == 'v')))

/-- `parse_semver`: everything from the first `-` is dropped before parsing. -/
def parseCore (text : Str) : Option Semver.Version :=
  Semver.parse ((text.dropWhile (· == 'v')).takeWhile (· != '-'))

/-- One segment of `semver::BuildMetadata`: leading zeros only break a numeric tie. -/
def cmpBuildSegment (a b : Str) : Ordering :=
  match a.all Char.isDigit, b.all Char.isDigit with
  | true, true =>
    let x := a.dropWhile (· == '0')
    let y := b.dropWhile (· == '0')
    (compare x.length y.length).then <| (cmpStr x y).then (compare a.length b.length)
  | true, false => .lt
  | false, true => .gt
  | false, false => cmpStr a b

/-- The order of `semver::BuildMetadata`, which `Version`'s `Ord` applies last. -/
def cmpBuild (a b : Str) : Ordering :=
  lexCmp cmpBuildSegment (splitOnP (· == '.') a) (splitOnP (· == '.') b)

/-- `comparison_key`: the version one side of `compare_versions` parses. -/
def comparisonKey (version : Str) : Option Semver.Version :=
  parseCore (comparisonText version)

/-- `compare_versions`: a text that does not parse sorts below every one that does, and two such
texts by their bytes. -/
def compareVersions (a b : Str) : Ordering :=
  match comparisonKey a, comparisonKey b with
  | some x, some y => (Semver.cmpVersion x y).then (cmpBuild x.build y.build)
  | none, none => cmpStr a b
  | none, some _ => .lt
  | some _, none => .gt

/-- `strict_semver`. -/
def strictSemver (version : Str) : Option Semver.Version :=
  let core :=
    if incompatible.isSuffixOf version then version.take (version.length - incompatible.length)
    else version
  match core with
  | 'v' :: rest => (Semver.parse rest).filter fun parsed => parsed.build.isEmpty
  | _ => none

/-- The formatter's `compare_versions`, `try_compare_versions`: `none` when a side does not
parse. -/
def tryCompare (a b : Str) : Option Ordering :=
  match strictSemver a, strictSemver b with
  | some x, some y => some (Semver.cmpVersion x y)
  | _, _ => none

/-- A byte of `is_version_token`. -/
def isTokenChar (c : Char) : Bool :=
  c.isAlphanum || c == '.' || c == '-' || c == '_' || c == '+' || c == '*'

/-- `recognise_requirement`: one `v`-led numeric version, surrounding whitespace allowed. -/
def recognised (requirement : Str) : Bool :=
  match trim requirement with
  | 'v' :: rest => rest.head?.any Char.isDigit && rest.all isTokenChar
  | _ => false

/-- `version_satisfies_requirement`, `go_version_matches`: the requirement is not trimmed. -/
def satisfies (version requirement : Str) : Bool :=
  version == requirement ||
    (requirement.isPrefixOf version &&
      match version.drop requirement.length with
      | [] => true
      | c :: _ => c == '.' || c == '-' || c == '+')

/-- Whether `compile_requirement` returns a matcher: a full version that is not a
pseudo-version. -/
def compiles (requirement : Str) : Bool :=
  !isPseudoVersion requirement && (strictSemver requirement).isSome

/-- The matcher's answer; `none` when there is no matcher. It judges every version. -/
def compiledMatches (version requirement : Str) : Option Bool :=
  if compiles requirement then some (satisfies version requirement) else none

end Deps.Model.Go
