import Deps.Model.Order

/-!
# The shared up-to-date heuristic

`lsp_helpers/formatter.rs`: `up_to_date_via_heuristic`, which Composer, Go, Gradle, Dart, Swift
and PyPI all take, with `caret_admits_up_to_date` and `relax_caret_floors`. `satisfies` is the
ecosystem's `version_satisfies_requirement`, called as `satisfies version requirement`.
-/

namespace Deps.Model.Heuristic

open Deps.Model

/-- `str::parse::<u64>`: ASCII digits below `2^64`, with an optional `+`. -/
def parseU64Plus : Str → Option Nat
  | '+' :: digits => parseU64 digits
  | s => parseU64 s

/-- `is_wildcard_component`. -/
def isWildcard (part : Str) : Bool :=
  part == ['x'] || part == ['X'] || part == ['*']

/-- `truncate_at_wildcard`. -/
def truncateAtWildcard (parts : List Str) : List Str :=
  parts.takeWhile fun p => !isWildcard p

/-- Three numeric components. -/
structure Triple where
  /-- The first. -/
  major : Nat
  /-- The second. -/
  minor : Nat
  /-- The third. -/
  patch : Nat
  deriving DecidableEq, Repr

/-- The order of `[u64; 3]`. -/
def cmpTriple (a b : Triple) : Ordering :=
  (compare a.major b.major).then <| (compare a.minor b.minor).then (compare a.patch b.patch)

/-- `parse_caret_components`: missing components are `0`, a fourth is not read. -/
def parseComponents (parts : List Str) : Option Triple :=
  match (parts.take 3).mapM parseU64Plus with
  | some ns => some ⟨ns.getD 0 0, ns.getD 1 0, ns.getD 2 0⟩
  | none => none

/-- `checked_add(1)`. -/
def increment (n : Nat) : Option Nat :=
  if n + 1 < 18446744073709551616 then some (n + 1) else none

/-- `caret_upper_bound`, for a requirement with `count` components. -/
def upperBound (lower : Triple) (count : Nat) : Option Triple :=
  let count := min count 3
  let components := [lower.major, lower.minor, lower.patch].take count
  match (components.findIdx? (· != 0)).getD (count - 1) with
  | 0 => (increment lower.major).map fun n => ⟨n, 0, 0⟩
  | 1 => (increment lower.minor).map fun n => ⟨lower.major, n, 0⟩
  | _ => (increment lower.patch).map fun n => ⟨lower.major, lower.minor, n⟩

/-- `CaretBound`: where the range of a `^` operand ends. -/
inductive CaretBound where
  /-- npm, Cargo, Composer: the left-most non-zero given component. -/
  | leftmostNonZero
  /-- pub: the next breaking version. -/
  | nextBreaking
  deriving DecidableEq, Repr

/-- `CaretBound::upper_bound`. -/
def CaretBound.upper (bound : CaretBound) (lower : Triple) (count : Nat) : Option Triple :=
  match bound with
  | .leftmostNonZero => upperBound lower count
  | .nextBreaking =>
    if lower.major = 0 then (increment lower.minor).map fun n => ⟨0, n, 0⟩
    else (increment lower.major).map fun n => ⟨n, 0, 0⟩

/-- `strip_version_suffix`. -/
def stripSuffix (version : Str) : Str :=
  version.takeWhile fun c => !(c == '-' || c == '+')

/-- `normalize_tag`: one leading `v` or `V` dropped. -/
def normalizeTag : Str → Str
  | 'v' :: rest => rest
  | 'V' :: rest => rest
  | s => s

/-- `caret_components`: the dot-separated components without that `v` or a suffix. -/
def caretComponents (version : Str) : List Str :=
  splitOnP (· == '.') (stripSuffix (normalizeTag version))

/-- A token separator of `relax_caret_floors`. -/
def isTokenSeparator (c : Char) : Bool :=
  isSpace c || c == '|' || c == ','

/-- The replacement of one `^` token, or `none` when the token stays. -/
def relaxToken (bound : CaretBound) : Str → Option Str
  | '^' :: body =>
    let effective := truncateAtWildcard (caretComponents (body.dropWhile isSpace))
    if effective.isEmpty then none
    else
      (parseComponents effective).bind fun lower =>
        (bound.upper lower effective.length).map fun upper =>
          ">=".toList ++ (toString lower.major).toList ++ ".0.0 <".toList ++
            (toString upper.major).toList ++ '.' :: (toString upper.minor).toList ++
            '.' :: (toString upper.patch).toList
  | _ => none

/-- The loop of `relax_caret_floors`; `token` is the pending token, reversed. A `^` alone takes
the spaces after it, so `^ 1.5` is the token `^1.5` (#2719). -/
def relaxFrom (bound : CaretBound) (token : Str) : Str → Str × Bool
  | [] =>
    let text := token.reverse
    ((relaxToken bound text).getD text, (relaxToken bound text).isSome)
  | c :: cs =>
    if isTokenSeparator c && !(isSpace c && token.dropWhile isSpace == ['^']) then
      let text := token.reverse
      let (rest, replaced) := relaxFrom bound [] cs
      ((relaxToken bound text).getD text ++ c :: rest, (relaxToken bound text).isSome || replaced)
    else relaxFrom bound (c :: token) cs

/-- `relax_caret_floors` with `" "` between the bounds. -/
def relaxCaretFloors (bound : CaretBound) (requirement : Str) : Option Str :=
  let (text, replaced) := relaxFrom bound [] requirement
  if replaced then some text else none

/-- A character that makes a `^` requirement more than one token. -/
def isCompoundChar (c : Char) : Bool :=
  isSpace c || c == '|' || c == '<' || c == '>' || c == '=' || c == '~' || c == '^' || c == ','

/-- `caret_admits_up_to_date`; `none` leaves the decision to `satisfies`. -/
def caretAdmits (bound : CaretBound) (latest : Str) : Str → Option Bool
  | '^' :: rest =>
    let body := rest.dropWhile isSpace
    if body.any isCompoundChar then none
    else
      let required := caretComponents body
      let actual := caretComponents latest
      let sameMajor :=
        match required, actual with
        | r :: _, v :: _ => isWildcard r || r == v
        | _, _ => false
      if !sameMajor then some false
      else
        let effective := truncateAtWildcard required
        if effective.isEmpty then some true
        else
          match parseComponents effective, parseComponents actual with
          | some lower, some candidate =>
            some ((bound.upper lower effective.length).all fun upper =>
              cmpTriple candidate upper == .lt)
          | _, _ => some true
  | _ => none

/-- `is_bounded_requirement_up_to_date` by default. -/
def upToDate (bound : CaretBound) (satisfies : Str → Str → Bool) (requirement latest : Str) :
    Bool :=
  (caretAdmits bound latest requirement).getD <|
    satisfies latest requirement ||
      (relaxCaretFloors bound requirement).any fun relaxed =>
        isBounded relaxed && satisfies latest relaxed

end Deps.Model.Heuristic
