import Deps.Model.Order

/-!
# `semver::Version`

Parsing and precedence of crate `semver` 1.0.28, for the Go and Swift models. Build metadata is
parsed but not compared: Go rejects a version that has it and `SwiftFormatter` drops it.
`semver::VersionReq` is in the Swift model.
-/

namespace Deps.Model.Semver

open Deps.Model

/-- A parsed version. -/
structure Version where
  /-- The first component. -/
  major : Nat
  /-- The second component. -/
  minor : Nat
  /-- The third component. -/
  patch : Nat
  /-- The pre-release identifiers; empty for a release. -/
  pre : List Str
  /-- The text after `+`; empty when there is none. -/
  build : Str
  deriving DecidableEq, Repr

/-- A numeric component: ASCII digits below `2^64` without a leading zero. -/
def numericIdentifier (s : Str) : Option Nat :=
  if s.head? == some '0' && decide (1 < s.length) then none else parseU64 s

/-- A character of a pre-release or build identifier. -/
def isIdentifierChar (c : Char) : Bool :=
  c.isAlphanum || c == '-'

/-- A non-empty identifier of a build. -/
def isBuildIdentifier (s : Str) : Bool :=
  !s.isEmpty && s.all isIdentifierChar

/-- A pre-release identifier: a numeric one has no leading zero. -/
def isPreIdentifier (s : Str) : Bool :=
  isBuildIdentifier s && !(isNumeric s && s.head? == some '0' && decide (1 < s.length))

/-- `Version::parse`. -/
def parse (s : Str) : Option Version :=
  let (head, build) :=
    match splitOnce '+' s with
    | some (h, b) => (h, some b)
    | none => (s, none)
  let (core, pre) :=
    match splitOnce '-' head with
    | some (c, p) => (c, some p)
    | none => (head, none)
  let preIds := pre.map (splitOnP (· == '.'))
  if !(preIds.all fun ids => ids.all isPreIdentifier) then none
  else if !(build.all fun b => (splitOnP (· == '.') b).all isBuildIdentifier) then none
  else
    match (splitOnP (· == '.') core).mapM numericIdentifier with
    | some [major, minor, patch] =>
      some ⟨major, minor, patch, preIds.getD [], build.getD []⟩
    | _ => none

/-- Numeric identifiers by length then text, and below every other identifier. -/
def cmpIdentifier (a b : Str) : Ordering :=
  match isNumeric a, isNumeric b with
  | true, true => (compare a.length b.length).then (cmpStr a b)
  | true, false => .lt
  | false, true => .gt
  | false, false => cmpStr a b

/-- A release is above every pre-release of the same core. -/
def cmpPre : List Str → List Str → Ordering
  | [], [] => .eq
  | [], _ :: _ => .gt
  | _ :: _, [] => .lt
  | a :: as, b :: bs => lexCmp cmpIdentifier (a :: as) (b :: bs)

/-- Precedence, without build metadata. -/
def cmpVersion (a b : Version) : Ordering :=
  (compare a.major b.major).then <| (compare a.minor b.minor).then <|
    (compare a.patch b.patch).then (cmpPre a.pre b.pre)

end Deps.Model.Semver
