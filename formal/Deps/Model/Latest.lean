/-!
# `latest_satisfying`

`lsp_helpers/formatted_dependency.rs`, generic over the version type. What the formatter
answers about the requirement and what the registry lists are the fields of `Query`.
-/

namespace Deps.Model.Latest

/-- `RequirementTag`: a requirement naming a channel. -/
inductive Channel where
  /-- The registry's latest. -/
  | latest
  /-- A channel the version list does not describe. -/
  | other
  deriving DecidableEq, Repr

/-- The inputs of one call. -/
structure Query (V : Type) where
  /-- `requirement_tag`. -/
  tag : Option Channel
  /-- `is_judgeable_requirement` within the length cap. -/
  judgeable : Bool
  /-- The compiled matcher. -/
  matcher : Option (V → Bool)
  /-- `requirement_floats_over_prereleases`. -/
  floats : Bool
  /-- `PrereleasePolicy::for_dependency` returned `StableOnly`. -/
  stableOnlyPolicy : Bool
  /-- Listed as a pre-release. -/
  prerelease : V → Bool
  /-- Yanked so that it no longer resolves. -/
  yanked : V → Bool
  /-- Listed versions, newest first. -/
  available : List V
  /-- The registry's latest. -/
  latest : V

/-- The answer. -/
inductive Result (V : Type) where
  /-- The pick. -/
  | listed (version : V)
  /-- Nothing listed satisfies the requirement. -/
  | noneListed
  /-- The requirement cannot be evaluated. -/
  | unmodellable
  deriving DecidableEq, Repr

variable {V : Type} [DecidableEq V]

/-- `pinned_ahead_of_latest` with a matcher: only versions newer than `latest` are admitted. -/
def pinnedAhead (q : Query V) (m : V → Bool) : Bool :=
  match q.available.findIdx? (· == q.latest) with
  | some at_ =>
    !(q.available.drop at_).any m && (q.available.take at_).any fun v => m v && !q.yanked v
  | none => false

/-- Where the scan starts. -/
def start (q : Query V) (m : V → Bool) : Nat :=
  if q.floats || pinnedAhead q m then 0 else (q.available.findIdx? (· == q.latest)).getD 0

/-- The part of `available` that is scanned. -/
def scanned (q : Query V) (m : V → Bool) : List V :=
  q.available.drop (start q m)

/-- Matched, not yanked, and allowed by the pre-release policy. -/
def admissible (q : Query V) (m : V → Bool) (v : V) : Bool :=
  m v && !q.yanked v &&
    (!(!q.floats && q.stableOnlyPolicy) || v == q.latest || !q.prerelease v)

/-- `latest_satisfying`. -/
def latestSatisfying (q : Query V) : Result V :=
  match q.tag with
  | some .latest => .listed q.latest
  | some .other => .unmodellable
  | none =>
    match q.judgeable, q.matcher with
    | true, some m =>
      match (scanned q m).find? (admissible q m) with
      | some v => .listed v
      | none => .noneListed
    | _, _ => .unmodellable

end Deps.Model.Latest
