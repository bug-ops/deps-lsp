import Lean.Data.Json
import Deps.Model.Maven
import Deps.Model.NuGet
import Deps.Model.RubyGems
import Deps.Model.Tag
import Deps.Model.Latest
import Deps.Model.Heuristic
import Deps.Model.Placeholder
import Deps.Model.Composer
import Deps.Model.Go
import Deps.Model.Gradle
import Deps.Model.Dart
import Deps.Model.Swift
import Deps.Model.Pep440

/-!
# Differential-testing oracle

JSON Lines: `{"op": ..., "input": {...}}` in, `{"ok": ...}` or `{"error": ...}` out. An ordering
is `"lt"`, `"eq"` or `"gt"`; an absent answer is `null`. `ecosystem` is `"maven"`, `"nuget"`,
`"rubygems"`, `"composer"`, `"go"`, `"gradle"`, `"dart"`, `"swift"` or `"pep440"`.

* `compare` `{ecosystem, a, b}` → `compare_versions` (not Gradle, Swift, PEP 440: an error)
* `try_compare` `{ecosystem: maven|nuget|go|gradle|swift|pep440, a, b}` → `try_compare_versions`
  or the formatter's partial `compare_versions`
* `range_compare` `{a, b}` → Maven's range comparator
* `tag_compare` `{a, b}` → `compare_tags` on strict tags, `null` otherwise
* `requirement` `{ecosystem, requirement, version}` → `{recognised}` alone when the requirement
  is not recognised or is over the length cap, else
  `{recognised, satisfies, matches, resolves, upToDate}` (`version` is also the `latest`)
* `explicitly_excluded` `{ecosystem: rubygems|composer|pep440, requirement, version}` →
  whether the requirement excludes the version by name (any text)
* `latest_satisfying` `{ecosystem, requirement, available, latest, yanked, prereleases,
  stableOnly}` → `{"listed": v}`, `"none_listed"` or `"unmodellable"`; for recognised
  requirements only
* `resolve_float` `{versions, pattern}` → the version or `null`
* `swift_bound` `{form, lower, upper}` → the requirement text of one `Package.swift` form;
  `form` is `"from"`, `"upToNextMajor"`, `"upToNextMinor"`, `"exact"`, `"halfOpen"` or
  `"closed"`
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
  /-- `compare_versions`, where it is total. -/
  compare : Option (Str → Str → Ordering)
  /-- The partial comparison. -/
  tryCompare : Option (Str → Str → Option Ordering)
  /-- Recognition. -/
  recognised : Str → Bool
  /-- `version_satisfies_requirement`. -/
  satisfies : Str → Str → Bool
  /-- Whether a matcher exists for `latest` and the requirement. -/
  compiles : Str → Str → Bool
  /-- The compiled matcher. -/
  matches_ : Str → Str → Option Bool
  /-- `requirement_already_resolves_to`. -/
  resolves : Str → Str → Bool
  /-- `is_requirement_up_to_date`. -/
  upToDate : Str → Str → Bool
  /-- `requirement_floats_over_prereleases`. -/
  floats : Str → Bool
  /-- Exclusion by name. -/
  excluded : Option (Str → Str → Bool)
  /-- `bounded_requirement_is_placeholder` or `bounded_requirement_is_unresolved`. -/
  unresolved : Str → Bool

/-- An ecosystem of `Phase 1`, whose matcher exists when it judges `latest`. -/
def rangeEco (compare : Str → Str → Ordering) (tryCompare : Option (Str → Str → Option Ordering))
    (recognised : Str → Bool) (satisfies : Str → Str → Bool)
    (matches_ : Str → Str → Option Bool) (resolves upToDate : Str → Str → Bool)
    (floats : Str → Bool) (excluded : Option (Str → Str → Bool)) (unresolved : Str → Bool) : Eco :=
  ⟨some compare, tryCompare, recognised, satisfies, fun latest r => (matches_ latest r).isSome,
    matches_, resolves, upToDate, floats, excluded, unresolved⟩

/-- An ecosystem that keeps the default "already resolves" and "up to date". -/
def heuristicEco (compare : Option (Str → Str → Ordering))
    (tryCompare : Option (Str → Str → Option Ordering)) (recognised : Str → Bool)
    (satisfies : Str → Str → Bool) (compiles : Str → Bool)
    (matches_ : Str → Str → Option Bool) (excluded : Option (Str → Str → Bool))
    (unresolved : Str → Bool)
    (upToDate : Str → Str → Bool := Heuristic.upToDate .leftmostNonZero satisfies) : Eco :=
  ⟨compare, tryCompare, recognised, satisfies, fun _ r => compiles r, matches_,
    fun v r => matches_ v r == some true, upToDate, fun _ => false, excluded,
    unresolved⟩

/-- Selects the ecosystem. -/
def eco (input : Json) : Except String Eco := do
  match ← input.getObjValAs? String "ecosystem" with
  | "maven" => pure (rangeEco Maven.compareVersions (some Maven.tryCompare) Maven.recognised
      Maven.satisfies Maven.compiledMatches Maven.alreadyResolvesTo Maven.upToDate
      (fun _ => false) none hasPlaceholder)
  | "nuget" => pure (rangeEco NuGet.compareVersions (some NuGet.tryCompare) NuGet.recognised
      NuGet.satisfies NuGet.compiledMatches NuGet.alreadyResolvesTo NuGet.upToDate
      (fun r => (NuGet.parseFloat r).any fun p => p.label.isSome) none
      -- `names_no_version` already rejects every MSBuild reference.
      hasPlaceholder)
  | "rubygems" => pure (rangeEco RubyGems.compareVersions none RubyGems.recognised
      RubyGems.satisfies RubyGems.compiledMatches RubyGems.alreadyResolvesTo RubyGems.upToDate
      (fun _ => false) (some RubyGems.explicitlyExcluded)
      fun r => hasPlaceholder r || hasRubyInterpolation r)
  | "composer" => pure (heuristicEco (some Composer.compareVersions)
      (none) Composer.recognised Composer.satisfies
      Composer.compiles Composer.compiledMatches (some Composer.explicitlyExcluded)
      Composer.isUnresolved Composer.upToDate)
  | "go" => pure (heuristicEco (some Go.compareVersions)
      (some Go.tryCompare) Go.recognised Go.satisfies
      Go.compiles Go.compiledMatches (none)
      (fun r => hasPlaceholder r || (Go.strictSemver r).isNone))
  | "gradle" => pure (heuristicEco (none)
      (some Gradle.tryCompare) Gradle.recognised Gradle.satisfies
      Gradle.compiles Gradle.compiledMatches (none)
      (fun r => hasPlaceholder r || Gradle.isUnresolved r))
  | "dart" => pure (heuristicEco (some Dart.compareVersions)
      (none) Dart.recognised Dart.satisfies
      Dart.compiles Dart.compiledMatches (none)
      Dart.isUnresolved Dart.upToDate)
  | "swift" => pure (heuristicEco (none)
      (some Swift.tryCompare) Swift.recognised Swift.satisfies
      Swift.compiles Swift.compiledMatches (none)
      Swift.isPlaceholder)
  | "pep440" => pure (heuristicEco (none)
      (some Pep440.tryCompare) Pep440.recognised Pep440.satisfies
      Pep440.compiles Pep440.compiledMatches (some Pep440.explicitlyExcluded)
      hasPlaceholder)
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
    if e.compiles latest r then some (fun v => e.matches_ v r == some true) else none
  let query : Latest.Query Str :=
    { tag := none, judgeable := !namesNoVersion r && !e.unresolved r, matcher, floats := e.floats r,
      stableOnlyPolicy := stableOnly, prerelease := prereleases.contains,
      yanked := yanked.contains, available, latest }
  pure <| match Latest.latestSatisfying query with
    | .listed v => Json.mkObj [("listed", Json.str (String.ofList v))]
    | .noneListed => "none_listed"
    | .unmodellable => "unmodellable"

/-- The `swift_bound` op. -/
def swiftBoundOp (input : Json) : Except String Json := do
  let form ← match ← input.getObjValAs? String "form" with
    | "from" => pure Swift.BoundForm.from_
    | "upToNextMajor" => pure .upToNextMajor
    | "upToNextMinor" => pure .upToNextMinor
    | "exact" => pure .exact
    | "halfOpen" => pure .halfOpen
    | "closed" => pure .closed
    | other => throw s!"unknown form: {other}"
  let lower ← str input "lower"
  let upper ← str input "upper"
  pure (Json.str (String.ofList (Swift.boundRequirement form lower upper)))

/-- Runs one model operation. -/
def handle : String → Json → Except String Json
  | "compare", input => do
    let e ← eco input
    let some compare := e.compare | throw "no compare for this ecosystem"
    pure (orderingJson (compare (← str input "a") (← str input "b")))
  | "try_compare", input => do
    let e ← eco input
    let some tryCompare := e.tryCompare | throw "no try_compare for this ecosystem"
    pure (optionJson orderingJson (tryCompare (← str input "a") (← str input "b")))
  | "range_compare", input => do
    pure (orderingJson (Maven.compareForRange (← str input "a") (← str input "b")))
  | "tag_compare", input => do
    pure (optionJson orderingJson (Tag.compareTags (← str input "a") (← str input "b")))
  | "requirement", input => requirementOp input
  | "explicitly_excluded", input => do
    let e ← eco input
    let some excluded := e.excluded | throw "no explicit exclusion for this ecosystem"
    pure (Json.bool (excluded (← str input "version") (← str input "requirement")))
  | "latest_satisfying", input => latestOp input
  | "swift_bound", input => swiftBoundOp input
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
