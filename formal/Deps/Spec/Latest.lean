import Deps.Model.Latest
import Deps.Model.NuGet
import Deps.Spec.Order

/-!
# `latest_satisfying` statements (VORD-004)
-/

namespace Deps.Spec

open Deps.Model Deps.Model.Latest

/-- `available` is sorted newest first by `cmp`. -/
def NewestFirst {V : Type} (cmp : V → V → Ordering) (versions : List V) : Prop :=
  versions.Pairwise fun newer older => cmp newer older ≠ .lt

/-- VORD-004: the pick is admissible and no admissible scanned version is greater. -/
def latestListedIsMax : Prop :=
  ∀ (V : Type) [DecidableEq V] (cmp : V → V → Ordering), IsTotalPreorder cmp →
    ∀ (q : Query V) (m : V → Bool), q.tag = none → q.judgeable = true → q.matcher = some m →
      NewestFirst cmp q.available →
      ∀ v, latestSatisfying q = .listed v →
        v ∈ scanned q m ∧ admissible q m v = true ∧
          ∀ w ∈ scanned q m, admissible q m w = true → cmp w v ≠ .gt

/-- VORD-004: `NoneListed` exactly when no scanned version is admissible. -/
def latestNoneListedIff : Prop :=
  ∀ (V : Type) [DecidableEq V] (q : Query V) (m : V → Bool),
    q.tag = none → q.judgeable = true → q.matcher = some m →
      (latestSatisfying q = .noneListed ↔ ∀ w ∈ scanned q m, admissible q m w = false)

/-- VORD-004: the channel and unjudgeable cases. -/
def latestUnscanned : Prop :=
  ∀ (V : Type) [DecidableEq V] (q : Query V),
    (q.tag = some .latest → latestSatisfying q = .listed q.latest) ∧
    (q.tag = some .other → latestSatisfying q = .unmodellable) ∧
    (q.tag = none → q.judgeable = false ∨ q.matcher.isNone = true →
      latestSatisfying q = .unmodellable)

/-- VORD-004: an admissible, scanned in-use version is never above the pick. -/
def latestNoDowngrade : Prop :=
  ∀ (V : Type) [DecidableEq V] (cmp : V → V → Ordering), IsTotalPreorder cmp →
    ∀ (q : Query V) (m : V → Bool), q.tag = none → q.judgeable = true → q.matcher = some m →
      NewestFirst cmp q.available →
      ∀ inUse ∈ scanned q m, admissible q m inUse = true →
        ∃ v, latestSatisfying q = .listed v ∧ cmp inUse v ≠ .gt

/-- VORD-004: a NuGet floor reported as not up to date is below `latest`. -/
def nugetOutdatedFloorBelowLatest : Prop :=
  ∀ r floor latest : Str, NuGet.isFloating r = false → NuGet.floorOf r = some floor →
    NuGet.upToDate r latest = false → NuGet.compareVersions floor latest = .lt

/-- The query of the witnesses: `2` is latest, `1` is admitted. -/
def sampleQuery : Query Nat :=
  { tag := none, judgeable := true, matcher := some (· < 2), floats := false,
    stableOnlyPolicy := true, prerelease := fun _ => false, yanked := fun _ => false,
    available := [2, 1, 0], latest := 2 }

/-- VORD-004 is not vacuous: a sorted list, a pick and an admissible in-use version. -/
theorem latest_witness :
    IsTotalPreorder (fun a b : Nat => compare a b) ∧
      NewestFirst (fun a b : Nat => compare a b) sampleQuery.available ∧
      latestSatisfying sampleQuery = .listed 1 ∧
      0 ∈ scanned sampleQuery (· < 2) ∧ admissible sampleQuery (· < 2) 0 = true :=
  ⟨⟨fun a => Nat.compare_eq_eq.mpr rfl, fun a b => (Nat.compare_swap b a).symm,
      fun _ _ _ hab hbc => Nat.compare_ne_gt.mpr
        (Nat.le_trans (Nat.compare_ne_gt.mp hab) (Nat.compare_ne_gt.mp hbc))⟩,
    by unfold NewestFirst sampleQuery; decide, by decide, by decide, by decide⟩

/-- The NuGet floor premise is reachable. -/
theorem nugetFloor_witness :
    ∃ r floor latest : Str, NuGet.isFloating r = false ∧ NuGet.floorOf r = some floor ∧
      NuGet.upToDate r latest = false :=
  ⟨['1'], ['1'], ['2'], by decide, by decide, by decide⟩

end Deps.Spec
