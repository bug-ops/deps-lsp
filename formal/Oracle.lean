import Lean.Data.Json
import Deps.Model.Maven
import Deps.Model.NuGet
import Deps.Model.RubyGems
import Deps.Model.Tag
import Deps.Model.Latest

/-!
# Differential-testing oracle

JSON Lines: `{"op": ..., "input": {...}}` in, `{"ok": ...}` or `{"error": ...}` out. An ordering
is `"lt"`, `"eq"` or `"gt"`; an absent answer is `null`. `ecosystem` is `"maven"`, `"nuget"` or
`"rubygems"`.

* `compare` `{ecosystem, a, b}` → `compare_versions`
* `try_compare` `{ecosystem: maven|nuget, a, b}` → `try_compare_versions` (RubyGems: an error)
* `range_compare` `{a, b}` → Maven's range comparator
* `tag_compare` `{a, b}` → `compare_tags` on strict tags, `null` otherwise
* `requirement` `{ecosystem, requirement, version}` → `{recognised}` alone when the requirement
  is not recognised or is over the length cap, else
  `{recognised, satisfies, matches, resolves, upToDate}` (`version` is also the `latest`)
* `explicitly_excluded` `{requirement, version}` →
  `version_explicitly_excluded_by_requirement` (RubyGems, any text)
* `latest_satisfying` `{ecosystem, requirement, available, latest, yanked, prereleases,
  stableOnly}` → `{"listed": v}`, `"none_listed"` or `"unmodellable"`; for recognised
  requirements only
* `resolve_float` `{versions, pattern}` → the version or `null`
-/

open Lean Deps.Model

/-- Encodes an ordering. -/
def orderingJson : Ordering → Json
  | .lt => "lt"
  | .eq => "eq"
  | .gt => "gt"

/-- Encodes an optional value. -/
def optionJson {α : Type} (f : α → Json) : Option α → Json
  | some a => f a
  | none => Json.null

/-- Reads a string field. -/
def str (input : Json) (key : String) : Except String Str :=
  (input.getObjValAs? String key).map String.toList

/-- Reads an array of strings. -/
def strs (input : Json) (key : String) : Except String (List Str) := do
  let values ← input.getObjValAs? (Array String) key
  pure (values.toList.map String.toList)

/-- The model functions of one ecosystem. -/
structure Eco where
  /-- `compare_versions`. -/
  compare : Str → Str → Ordering
  /-- Recognition. -/
  recognised : Str → Bool
  /-- `version_satisfies_requirement`. -/
  satisfies : Str → Str → Bool
  /-- The compiled matcher. -/
  matches_ : Str → Str → Option Bool
  /-- `requirement_already_resolves_to`. -/
  resolves : Str → Str → Bool
  /-- `is_requirement_up_to_date`. -/
  upToDate : Str → Str → Bool
  /-- `requirement_floats_over_prereleases`. -/
  floats : Str → Bool

/-- Selects the ecosystem. -/
def eco (input : Json) : Except String Eco := do
  match ← input.getObjValAs? String "ecosystem" with
  | "maven" => pure ⟨Maven.compareVersions, Maven.recognised, Maven.satisfies,
      Maven.compiledMatches, Maven.alreadyResolvesTo, Maven.upToDate, fun _ => false⟩
  | "nuget" => pure ⟨NuGet.compareVersions, NuGet.recognised, NuGet.satisfies,
      NuGet.compiledMatches, NuGet.alreadyResolvesTo, NuGet.upToDate,
      fun r => (NuGet.parseFloat r).any fun p => p.label.isSome⟩
  | "rubygems" => pure ⟨RubyGems.compareVersions, RubyGems.recognised, RubyGems.satisfies,
      RubyGems.compiledMatches, RubyGems.alreadyResolvesTo, RubyGems.upToDate, fun _ => false⟩
  | other => throw s!"unknown ecosystem: {other}"

/-- The `requirement` op. -/
def requirementOp (input : Json) : Except String Json := do
  let e ← eco input
  let r ← str input "requirement"
  let v ← str input "version"
  if !(e.recognised r && isBounded r) then
    return Json.mkObj [("recognised", false)]
  pure <| Json.mkObj [("recognised", true), ("satisfies", e.satisfies v r),
    ("matches", optionJson Json.bool (e.matches_ v r)), ("resolves", e.resolves v r),
    ("upToDate", e.upToDate r v)]

/-- The `latest_satisfying` op. -/
def latestOp (input : Json) : Except String Json := do
  let e ← eco input
  let r ← str input "requirement"
  unless e.recognised r && isBounded r do throw "requirement is not recognised"
  let available ← strs input "available"
  let latest ← str input "latest"
  let yanked ← strs input "yanked"
  let prereleases ← strs input "prereleases"
  let stableOnly ← input.getObjValAs? Bool "stableOnly"
  let matcher : Option (Str → Bool) :=
    (e.matches_ latest r).map fun _ v => e.matches_ v r == some true
  let query : Latest.Query Str :=
    { tag := none, judgeable := true, matcher, floats := e.floats r,
      stableOnlyPolicy := stableOnly, prerelease := prereleases.contains,
      yanked := yanked.contains, available, latest }
  pure <| match Latest.latestSatisfying query with
    | .listed v => Json.mkObj [("listed", Json.str (String.ofList v))]
    | .noneListed => "none_listed"
    | .unmodellable => "unmodellable"

/-- Runs one model operation. -/
def handle : String → Json → Except String Json
  | "compare", input => do
    let e ← eco input
    pure (orderingJson (e.compare (← str input "a") (← str input "b")))
  | "try_compare", input => do
    let a ← str input "a"
    let b ← str input "b"
    match ← input.getObjValAs? String "ecosystem" with
    | "maven" => pure (optionJson orderingJson (Maven.tryCompare a b))
    | "nuget" => pure (optionJson orderingJson (NuGet.tryCompare a b))
    | other => throw s!"no try_compare for {other}"
  | "range_compare", input => do
    pure (orderingJson (Maven.compareForRange (← str input "a") (← str input "b")))
  | "tag_compare", input => do
    pure (optionJson orderingJson (Tag.compareTags (← str input "a") (← str input "b")))
  | "requirement", input => requirementOp input
  | "explicitly_excluded", input => do
    pure (Json.bool (RubyGems.explicitlyExcluded (← str input "version") (← str input "requirement")))
  | "latest_satisfying", input => latestOp input
  | "resolve_float", input => do
    let versions ← strs input "versions"
    let pattern ← str input "pattern"
    pure (optionJson (fun v => Json.str (String.ofList v)) (NuGet.resolveFloat versions pattern))
  | op, _ => throw s!"unknown op: {op}"

/-- Answers one request line. -/
def respond (line : String) : Json :=
  let result : Except String Json := do
    let req ← Json.parse line
    let op ← req.getObjValAs? String "op"
    handle op ((req.getObjVal? "input").toOption.getD Json.null)
  match result with
  | .ok out => Json.mkObj [("ok", out)]
  | .error err => Json.mkObj [("error", Json.str err)]

-- `partial`: an input stream gives no termination measure, and no theorem depends on this loop.
/-- Reads JSON Lines from stdin until EOF. -/
partial def serve (stdin stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  stdout.putStrLn (respond line).compress
  stdout.flush
  serve stdin stdout

/-- Entry point. -/
def main : IO Unit := do
  serve (← IO.getStdin) (← IO.getStdout)
