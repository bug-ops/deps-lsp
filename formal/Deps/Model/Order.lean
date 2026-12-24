/-!
# Strings and comparator combinators shared by the ecosystem models

Strings are `List Char`: Rust compares `str` by UTF-8 bytes, which orders like code points.
-/

namespace Deps.Model

/-- A Rust `str`, as its list of characters. -/
abbrev Str := List Char

/-- Lexicographic comparison in which a strict prefix is smaller. -/
def lexCmp {α : Type} (cmp : α → α → Ordering) : List α → List α → Ordering
  | [], [] => .eq
  | [], _ :: _ => .lt
  | _ :: _, [] => .gt
  | a :: as, b :: bs => (cmp a b).then (lexCmp cmp as bs)

/-- The padding `d` against every element of a list. -/
def padLeft {α : Type} (cmp : α → α → Ordering) (d : α) : List α → Ordering
  | [] => .eq
  | b :: bs => (cmp d b).then (padLeft cmp d bs)

/-- Every element of a list against the padding `d`. -/
def padRight {α : Type} (cmp : α → α → Ordering) (d : α) : List α → Ordering
  | [] => .eq
  | a :: as => (cmp a d).then (padRight cmp d as)

/-- Lexicographic comparison in which the shorter list is padded with `d`. -/
def padCmp {α : Type} (cmp : α → α → Ordering) (d : α) : List α → List α → Ordering
  | [], bs => padLeft cmp d bs
  | a :: as, [] => (cmp a d).then (padRight cmp d as)
  | a :: as, b :: bs => (cmp a b).then (padCmp cmp d as bs)

/-- Byte order of two strings. -/
def cmpStr : Str → Str → Ordering :=
  lexCmp fun a b => compare a.toNat b.toNat

/-- The value of a string of ASCII digits. -/
def natOf (s : Str) : Nat :=
  s.foldl (fun n c => 10 * n + (c.toNat - '0'.toNat)) 0

/-- A non-empty string of ASCII digits. -/
def isNumeric (s : Str) : Bool :=
  !s.isEmpty && s.all Char.isDigit

/-- `str::parse::<u64>` on text without a `+` sign. -/
def parseU64 (s : Str) : Option Nat :=
  if isNumeric s && decide (natOf s < 18446744073709551616) then some (natOf s) else none

/-- Rust `char::is_whitespace`: the Unicode `White_Space` property. -/
def isSpace (c : Char) : Bool :=
  let n := c.toNat
  (decide (9 ≤ n) && decide (n ≤ 13)) || n == 32 || n == 133 || n == 160 || n == 5760 ||
    (decide (8192 ≤ n) && decide (n ≤ 8202)) || n == 8232 || n == 8233 || n == 8239 ||
    n == 8287 || n == 12288

/-- `str::trim_start`. -/
def trimStart (s : Str) : Str :=
  s.dropWhile isSpace

/-- `str::trim`. -/
def trim (s : Str) : Str :=
  (trimStart (trimStart s).reverse).reverse

/-- `str::split` on every character satisfying `p`; empty pieces are kept. -/
def splitOnP (p : Char → Bool) : Str → List Str
  | [] => [[]]
  | c :: cs =>
    if p c then [] :: splitOnP p cs
    else
      match splitOnP p cs with
      | [] => [[c]]
      | piece :: rest => (c :: piece) :: rest

/-- `str::split_once` on one character. -/
def splitOnce (sep : Char) : Str → Option (Str × Str)
  | [] => none
  | c :: cs =>
    if c == sep then some ([], cs)
    else (splitOnce sep cs).map fun (a, b) => (c :: a, b)

/-- `str::strip_suffix` with one character. -/
def stripLast (last : Char) (s : Str) : Option Str :=
  match s.reverse with
  | c :: rest => if c == last then some rest.reverse else none
  | [] => none

/-- Length in bytes of the UTF-8 encoding. -/
def utf8Len (s : Str) : Nat :=
  s.foldl (fun n c => n + c.utf8Size) 0

/-- `MAX_REQUIREMENT_LEN`: a longer requirement is never evaluated. -/
def maxRequirementLen : Nat := 256

/-- Whether `BoundedVersionReq::new` accepts the requirement. -/
def isBounded (requirement : Str) : Bool :=
  decide (utf8Len requirement ≤ maxRequirementLen)

end Deps.Model
