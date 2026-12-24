import Deps.Model.Order

/-!
# Git tags

`TagOrder` of `lsp_helpers/git_ref.rs`, reached through `compare_tags` with strict
`vX.Y.Z[-pre]` tags. Lenient tag parsing is not modelled.
-/

namespace Deps.Model.Tag

open Deps.Model

/-- A pre-release identifier; `4-1` compares as the number pair. -/
inductive Ident where
  /-- A number, or `n-m`. -/
  | num (major : Nat) (suffix : Option Nat)
  /-- Anything else. -/
  | alpha (text : Str)
  deriving DecidableEq, Repr

/-- A parsed tag. -/
structure Version where
  /-- Major. -/
  major : Nat
  /-- Minor. -/
  minor : Nat
  /-- Patch. -/
  patch : Nat
  /-- Empty for a release. -/
  pre : List Ident
  deriving DecidableEq, Repr

/-- Digits without a leading zero. -/
def canonicalNat (s : Str) : Option Nat :=
  if isNumeric s && (s == ['0'] || s.head? != some '0') then some (natOf s) else none

/-- `PreIdent::parse`. -/
def ident (s : Str) : Ident :=
  match canonicalNat s with
  | some n => .num n none
  | none =>
    match splitOnce '-' s with
    | some (n, m) =>
      match canonicalNat n, canonicalNat m with
      | some n, some m => .num n (some m)
      | _, _ => .alpha s
    | none => .alpha s

/-- A release component. -/
def component (s : Str) : Option Nat :=
  (canonicalNat s).filter (· < 18446744073709551616)

/-- A SemVer pre-release identifier. -/
def validIdent (s : Str) : Bool :=
  !s.isEmpty && s.all (fun c => c.isAlphanum || c == '-') &&
    (!s.all Char.isDigit || (canonicalNat s).isSome)

/-- A strict tag, or `none`. -/
def parse (tag : Str) : Option Version :=
  let text :=
    match tag with
    | 'v' :: rest => rest
    | 'V' :: rest => rest
    | _ => tag
  let core := text.takeWhile (· != '-')
  let pre :=
    match text.dropWhile (· != '-') with
    | [] => some []
    | _ :: tail =>
      let parts := splitOnP (· == '.') tail
      if parts.all validIdent then some (parts.map ident) else none
  match (splitOnP (· == '.') core).mapM component, pre with
  | some [major, minor, patch], some pre => some { major, minor, patch, pre }
  | _, _ => none

/-- A missing suffix is below every suffix. -/
def cmpSuffix : Option Nat → Option Nat → Ordering
  | none, none => .eq
  | none, some _ => .lt
  | some _, none => .gt
  | some a, some b => compare a b

/-- The derived order of `PreIdent`. -/
def cmpIdent : Ident → Ident → Ordering
  | .num a x, .num b y => (compare a b).then (cmpSuffix x y)
  | .alpha a, .alpha b => cmpStr a b
  | .num _ _, .alpha _ => .lt
  | .alpha _, .num _ _ => .gt

/-- A release is above every pre-release of the same core. -/
def cmpPre : List Ident → List Ident → Ordering
  | [], [] => .eq
  | [], _ :: _ => .gt
  | _ :: _, [] => .lt
  | a, b => lexCmp cmpIdent a b

/-- `TagOrder::cmp`. -/
def cmpVersion (a b : Version) : Ordering :=
  (compare a.major b.major).then <| (compare a.minor b.minor).then <|
    (compare a.patch b.patch).then <| cmpPre a.pre b.pre

/-- `compare_tags` on two strict tags; `none` otherwise. -/
def compareTags (a b : Str) : Option Ordering :=
  match parse a, parse b with
  | some a, some b => some (cmpVersion a b)
  | _, _ => none

end Deps.Model.Tag
