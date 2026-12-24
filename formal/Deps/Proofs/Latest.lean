import Deps.Spec.Latest
import Deps.Proofs.Order

/-!
# Proofs for `Deps.Spec.Latest`
-/

namespace Deps.Proofs

open Deps.Model Deps.Model.Latest Deps.Spec

section

variable {V : Type} [DecidableEq V] {q : Query V} {m : V → Bool}

theorem latestSatisfying_scan (tag : q.tag = none) (judge : q.judgeable = true)
    (matcher : q.matcher = some m) :
    latestSatisfying q =
      match (scanned q m).find? (admissible q m) with
      | some v => .listed v
      | none => .noneListed := by
  simp only [latestSatisfying, tag, judge, matcher]
  rfl

theorem listed_iff_find (tag : q.tag = none) (judge : q.judgeable = true)
    (matcher : q.matcher = some m) (v : V) :
    latestSatisfying q = .listed v ↔ (scanned q m).find? (admissible q m) = some v := by
  rw [latestSatisfying_scan tag judge matcher]
  cases (scanned q m).find? (admissible q m) <;> simp

omit [DecidableEq V] in
/-- In a list sorted newest first, the first hit of `find?` is not below any other hit. -/
theorem find_is_max {cmp : V → V → Ordering} (T : IsTotalPreorder cmp) {p : V → Bool}
    {l : List V} (sorted : NewestFirst cmp l) {v : V} (h : l.find? p = some v) :
    ∀ w ∈ l, p w = true → cmp w v ≠ .gt := by
  intro w hw hp
  obtain ⟨_, before, after, rfl, missed⟩ := List.find?_eq_some_iff_append.mp h
  rcases List.mem_append.mp hw with hb | ha
  · have := missed w hb
    simp [hp] at this
  · rcases List.mem_cons.mp ha with rfl | ha
    · rw [T.refl]; decide
    · have tail := (List.pairwise_append.mp sorted).2.1
      exact (le_iff_ge T w v).mpr ((List.pairwise_cons.mp tail).1 w ha)

end

theorem latestListedIsMax : Deps.Spec.latestListedIsMax := by
  intro V _ cmp T q m tag judge matcher sorted v h
  have found := (listed_iff_find tag judge matcher v).mp h
  exact ⟨List.mem_of_find?_eq_some found, List.find?_some found,
    find_is_max T (List.Pairwise.drop sorted) found⟩

theorem latestNoneListedIff : Deps.Spec.latestNoneListedIff := by
  intro V _ q m tag judge matcher
  rw [latestSatisfying_scan tag judge matcher]
  cases h : (scanned q m).find? (admissible q m) with
  | none =>
    simp only [true_iff]
    intro w hw
    simpa using List.find?_eq_none.mp h w hw
  | some v =>
    simp only [reduceCtorEq, false_iff]
    intro all
    have hit : admissible q m v = true := List.find?_some h
    rw [all v (List.mem_of_find?_eq_some h)] at hit
    exact Bool.false_ne_true hit

theorem latestUnscanned : Deps.Spec.latestUnscanned := by
  intro V _ q
  refine ⟨fun h => ?_, fun h => ?_, fun h cases => ?_⟩
  · simp [latestSatisfying, h]
  · simp [latestSatisfying, h]
  · unfold latestSatisfying
    rw [h]
    rcases cases with hj | hm
    · rw [hj]
    · rw [Option.isNone_iff_eq_none] at hm
      rw [hm]
      cases q.judgeable <;> rfl

theorem latestNoDowngrade : Deps.Spec.latestNoDowngrade := by
  intro V _ cmp T q m tag judge matcher sorted inUse mem adm
  have some : ((scanned q m).find? (admissible q m)).isSome = true :=
    List.find?_isSome.mpr ⟨inUse, mem, adm⟩
  obtain ⟨v, found⟩ := Option.isSome_iff_exists.mp some
  exact ⟨v, (listed_iff_find tag judge matcher v).mpr found,
    find_is_max T (List.Pairwise.drop sorted) found inUse mem adm⟩

theorem nugetOutdatedFloorBelowLatest : Deps.Spec.nugetOutdatedFloorBelowLatest := by
  intro r floor latest floating bound outdated
  simpa [NuGet.upToDate, floating, bound] using outdated

end Deps.Proofs
