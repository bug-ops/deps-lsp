import Deps.Model.Order

/-!
# Bracket intervals and requirement shapes

`deps_core::interval` (standard brackets) and the two recognisers of
`lsp_helpers/requirement_shape.rs` that Maven and NuGet use.
-/

namespace Deps.Model

/-- One end of an interval. -/
inductive Edge where
  /-- No bound. -/
  | open
  /-- The bound belongs to the interval. -/
  | incl (version : Str)
  /-- The bound does not belong to the interval. -/
  | excl (version : Str)
  deriving DecidableEq, Repr

/-- A parsed interval. -/
inductive Range where
  /-- `[1.0]`. -/
  | exact (version : Str)
  /-- Two edges. -/
  | interval (lower upper : Edge)
  /-- Inverted or open-ended on an equal pair: matches nothing. -/
  | empty
  deriving DecidableEq, Repr

/-- `range_from_edges`. -/
def rangeFromEdges (cmp : Str → Str → Ordering) : Edge → Edge → Option Range
  | .open, .open => none
  | lower@(.incl l), upper@(.incl u) =>
    some (if cmp l u == .gt then .empty else .interval lower upper)
  | lower@(.incl l), upper@(.excl u) =>
    some (if cmp l u == .lt then .interval lower upper else .empty)
  | lower@(.excl l), upper@(.incl u) =>
    some (if cmp l u == .lt then .interval lower upper else .empty)
  | lower@(.excl l), upper@(.excl u) =>
    some (if cmp l u == .lt then .interval lower upper else .empty)
  | lower, upper => some (.interval lower upper)

/-- Whether a character is one of `[ ] ( )`. -/
def isBracket (c : Char) : Bool :=
  c == '[' || c == ']' || c == '(' || c == ')'

/-- `parse_interval` with `BracketStyle::Standard`. -/
def parseInterval (cmp : Str → Str → Ordering) (s : Str) : Option Range :=
  match trim s with
  | first :: rest =>
    match rest.reverse with
    | last :: innerRev =>
      let inner := innerRev.reverse
      if !(first == '[' || first == '(') || !(last == ']' || last == ')') then none
      else if inner.any isBracket then none
      else
        match splitOnce ',' inner with
        | some (lo, hi) =>
          if hi.contains ',' then none
          else
            let edge := fun (side : Str) (inclusive : Bool) =>
              if (trim side).isEmpty then Edge.open
              else if inclusive then Edge.incl (trim side) else Edge.excl (trim side)
            rangeFromEdges cmp (edge lo (first == '[')) (edge hi (last == ']'))
        | none =>
          if (trim inner).isEmpty || !(first == '[' && last == ']') then none
          else some (.exact (trim inner))
    | [] => none
  | [] => none

/-- Whether `v` is not below the lower edge. -/
def admitsAtOrBelow (cmp : Str → Str → Ordering) (v : Str) : Edge → Bool
  | .open => true
  | .incl b => cmp v b != .lt
  | .excl b => cmp v b == .gt

/-- Whether `v` is not above the upper edge. -/
def admitsAtOrAbove (cmp : Str → Str → Ordering) (v : Str) : Edge → Bool
  | .open => true
  | .incl b => cmp v b != .gt
  | .excl b => cmp v b == .lt

/-- `interval::contains`. -/
def rangeContains (cmp : Str → Str → Ordering) (v : Str) : Range → Bool
  | .exact t => cmp v t == .eq
  | .interval lower upper => admitsAtOrBelow cmp v lower && admitsAtOrAbove cmp v upper
  | .empty => false

/-- `is_version_token`. -/
def isVersionToken (s : Str) : Bool :=
  !s.isEmpty &&
    s.all fun c => c.isAlphanum || c == '.' || c == '-' || c == '_' || c == '+' || c == '*'

/-- `is_named_version`. -/
def isNamedVersion (s : Str) : Bool :=
  let lower := s.map Char.toLower
  let channel := lower == ['l', 'a', 't', 'e', 's', 't'] ||
    lower == ['r', 'e', 'l', 'e', 'a', 's', 'e'] ||
    ['l', 'a', 't', 'e', 's', 't', '.'].isPrefixOf lower
  !channel && !s.contains '*' && isVersionToken s && s.any fun c => c.isAlphanum || c == '+'

/-- `is_numeric_led_version`. -/
def isNumericLedVersion (s : Str) : Bool :=
  (match s with
    | c :: _ => c.isDigit || c == '*'
    | [] => false) && isVersionToken s

/-- One `[...]` or `(...)` group at the head of `s`, and the text after it. -/
def takeGroup (accepts : Str → Bool) : Str → Option Str
  | opener :: body =>
    if !(opener == '[' || opener == '(') then none
    else
      match body.dropWhile fun c => !isBracket c with
      | closer :: tail =>
        if !(closer == ']' || closer == ')') then none
        else
          let ok :=
            match (splitOnP (· == ',') (body.takeWhile fun c => !isBracket c)).map trim with
            | [exact] => opener == '[' && closer == ']' && accepts exact
            | [lower, upper] =>
              !(lower.isEmpty && upper.isEmpty) && (lower.isEmpty || accepts lower) &&
                (upper.isEmpty || accepts upper)
            | _ => false
          if ok then some tail else none
      | [] => none
  | [] => none

/-- The loop of `count_intervals`; `fuel` bounds the number of groups. -/
def countFrom (accepts : Str → Bool) : Nat → Str → Option Nat
  | 0, _ => none
  | fuel + 1, s =>
    match takeGroup accepts s with
    | none => none
    | some tail =>
      match trimStart tail with
      | [] => some 1
      | ',' :: rest => (countFrom accepts fuel (trimStart rest)).map (· + 1)
      | _ => none

/-- `count_intervals` with `IntervalBrackets::Standard`. -/
def countIntervals (accepts : Str → Bool) (s : Str) : Option Nat :=
  countFrom accepts ((trim s).length + 1) (trim s)

end Deps.Model
