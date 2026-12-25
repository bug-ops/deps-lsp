import Deps.Spec.Heuristic
import Deps.Proofs.Order

/-!
# Proofs for `Deps.Spec.Heuristic`
-/

namespace Deps.Proofs

open Deps.Model Deps.Model.Heuristic Deps.Spec

theorem relaxToken_none {bound : CaretBound} {token : Str} (h : '^' ∉ token) :
    relaxToken bound token = none := by
  unfold relaxToken
  split
  · exact absurd (List.mem_cons_self ..) h
  · rfl

theorem relaxFrom_unchanged {bound : CaretBound} {token text : Str} (ht : '^' ∉ token)
    (hs : '^' ∉ text) : (relaxFrom bound token text).2 = false := by
  induction text generalizing token with
  | nil => simp [relaxFrom, relaxToken_none (show '^' ∉ token.reverse by simpa using ht)]
  | cons c cs ih =>
    have hc : '^' ≠ c := fun e => hs (e ▸ List.mem_cons_self ..)
    have hcs : '^' ∉ cs := fun m => hs (List.mem_cons_of_mem _ m)
    unfold relaxFrom
    split
    · simp [relaxToken_none (show '^' ∉ token.reverse by simpa using ht),
        ih (token := []) (by simp) hcs]
    · exact ih (by simp [ht, hc]) hcs

theorem caretAdmits_none {bound : CaretBound} {latest requirement : Str}
    (h : requirement.head? ≠ some '^') : caretAdmits bound latest requirement = none := by
  unfold caretAdmits
  split
  · exact absurd rfl h
  · rfl

theorem heuristicWithoutCaret : Deps.Spec.heuristicWithoutCaret := by
  intro bound satisfies requirement latest h
  have head : requirement.head? ≠ some '^' := fun e => h (List.mem_of_head? e)
  have relaxed : relaxCaretFloors bound requirement = none := by
    simp [relaxCaretFloors, relaxFrom_unchanged (token := []) (by simp) h]
  simp [upToDate, caretAdmits_none head, relaxed]

theorem heuristicSatisfiedIsUpToDate : Deps.Spec.heuristicSatisfiedIsUpToDate := by
  intro bound satisfies requirement latest head h
  simp [upToDate, caretAdmits_none head, h]

section Components

theorem digit_of_numeric {s : Str} (h : isNumeric s = true) : ∀ c ∈ s, c.isDigit = true := by
  simp only [isNumeric, Bool.and_eq_true, List.all_eq_true] at h
  exact h.2

theorem digit_ne {c d : Char} (h : c.isDigit = true) (hd : d.isDigit = false) : c ≠ d := by
  intro e; rw [e, hd] at h; cases h

theorem digit_not_space {c : Char} (h : c.isDigit = true) : isSpace c = false := by
  have h' : 48 ≤ c.toNat ∧ c.toNat ≤ 57 := by
    simp only [Char.isDigit, Bool.and_eq_true, decide_eq_true_eq] at h
    exact ⟨UInt32.le_iff_toNat_le.mp h.1, UInt32.le_iff_toNat_le.mp h.2⟩
  simp only [isSpace, Bool.or_eq_false_iff, Bool.and_eq_false_iff, decide_eq_false_iff_not,
    beq_eq_false_iff_ne]
  omega

/-- A character of a dotted version is a digit or `.`. -/
theorem mem_dotted {M m p : Str} (hM : IsComponent M) (hm : IsComponent m)
    (hp : IsComponent p) : ∀ c ∈ dotted M m p, c.isDigit = true ∨ c = '.' := by
  intro c hc
  simp only [dotted, List.mem_append, List.mem_cons] at hc
  rcases hc with (h | h | h) | h | h
  · exact .inl (digit_of_numeric hM.1 c h)
  · exact .inr h
  · exact .inl (digit_of_numeric hm.1 c h)
  · exact .inr h
  · exact .inl (digit_of_numeric hp.1 c h)

theorem stripSuffix_dotted {M m p : Str} (hM : IsComponent M) (hm : IsComponent m)
    (hp : IsComponent p) : stripSuffix (dotted M m p) = dotted M m p := by
  have h : ∀ c ∈ dotted M m p, (!(c == '-' || c == '+')) = true := by
    intro c hc
    rcases mem_dotted hM hm hp c hc with d | rfl
    · simp [digit_ne d (d := '-') (by decide), digit_ne d (d := '+') (by decide)]
    · decide
  simpa [stripSuffix] using List.takeWhile_append_of_pos (l₂ := []) h

theorem split_dotted {M m p : Str} (hM : IsComponent M) (hm : IsComponent m)
    (hp : IsComponent p) : splitOnP (· == '.') (dotted M m p) = [M, m, p] := by
  have free : ∀ s : Str, IsComponent s → ∀ c ∈ s, (c == '.') = false := fun s hs c hc =>
    beq_false_of_ne (digit_ne (digit_of_numeric hs.1 c hc) (by decide))
  have h : dotted M m p = M ++ '.' :: (m ++ '.' :: p) := by simp [dotted]
  rw [h, splitOnP_first (free M hM) (by decide), splitOnP_first (free m hm) (by decide),
    splitOnP_none (free p hp)]

theorem not_wildcard {s : Str} (h : IsComponent s) : isWildcard s = false := by
  have d := digit_of_numeric h.1
  have no : ∀ w : Char, w.isDigit = false → (s == [w]) = false := fun w hw =>
    beq_false_of_ne fun e => digit_ne (d w (by rw [e]; simp)) hw rfl
  simp [isWildcard, no 'x' (by decide), no 'X' (by decide), no '*' (by decide)]

theorem parse_component {s : Str} (h : IsComponent s) : parseU64Plus s = some (natOf s) := by
  have hu : parseU64 s = some (natOf s) := by
    have : natOf s < 18446744073709551616 := by have := h.2; omega
    simp [parseU64, h.1, this]
  unfold parseU64Plus
  split
  · next digits =>
    exact absurd (digit_of_numeric h.1 '+' (List.mem_cons_self ..)) (by decide)
  · exact hu

theorem parse_three {M m p : Str} (hM : IsComponent M) (hm : IsComponent m)
    (hp : IsComponent p) : parseComponents [M, m, p] = some ⟨natOf M, natOf m, natOf p⟩ := by
  simp [parseComponents, parse_component hM, parse_component hm, parse_component hp]

theorem not_compound {M m p : Str} (hM : IsComponent M) (hm : IsComponent m)
    (hp : IsComponent p) : (dotted M m p).any isCompoundChar = false := by
  rw [List.any_eq_false]
  intro c hc
  rcases mem_dotted hM hm hp c hc with d | rfl
  · simp [isCompoundChar, digit_not_space d, digit_ne d (d := '|') (by decide),
      digit_ne d (d := '<') (by decide), digit_ne d (d := '>') (by decide),
      digit_ne d (d := '=') (by decide), digit_ne d (d := '~') (by decide),
      digit_ne d (d := '^') (by decide), digit_ne d (d := ',') (by decide)]
  · decide

theorem normalizeTag_dotted {u M m p : Str} (hu : IsVPrefix u) (hM : IsComponent M) :
    normalizeTag (u ++ dotted M m p) = dotted M m p := by
  rcases hu with rfl | rfl | rfl
  · have d := digit_of_numeric hM.1
    have ne : M ≠ [] := fun e => by
      have h := hM.1
      rw [e] at h
      exact absurd h (by decide)
    cases M with
    | nil => exact absurd rfl ne
    | cons c cs =>
      have hc := d c (List.mem_cons_self ..)
      simp only [dotted, List.nil_append, List.cons_append]
      unfold normalizeTag
      split
      · next h => exact absurd (List.cons.inj h).1 (digit_ne hc (by decide))
      · next h => exact absurd (List.cons.inj h).1 (digit_ne hc (by decide))
      · rfl
  · rfl
  · rfl

theorem caretComponents_dotted {u M m p : Str} (hu : IsVPrefix u) (hM : IsComponent M)
    (hm : IsComponent m) (hp : IsComponent p) :
    caretComponents (u ++ dotted M m p) = [M, m, p] := by
  rw [caretComponents, normalizeTag_dotted hu hM, stripSuffix_dotted hM hm hp,
    split_dotted hM hm hp]

theorem not_compound_prefixed {u M m p : Str} (hu : IsVPrefix u) (hM : IsComponent M)
    (hm : IsComponent m) (hp : IsComponent p) :
    (u ++ dotted M m p).any isCompoundChar = false := by
  have pre : u.any isCompoundChar = false := by
    rcases hu with rfl | rfl | rfl <;> decide
  rw [List.any_append, pre, not_compound hM hm hp]
  rfl

theorem trimmed_prefixed {g u M m p : Str} (hg : ∀ c ∈ g, isSpace c = true)
    (hu : IsVPrefix u) (hM : IsComponent M) :
    (g ++ (u ++ dotted M m p)).dropWhile isSpace = u ++ dotted M m p := by
  rw [List.dropWhile_append_of_pos hg]
  have head : ∃ c tail, u ++ dotted M m p = c :: tail ∧ isSpace c = false := by
    rcases hu with rfl | rfl | rfl
    · cases M with
      | nil => exact absurd hM.1 (by decide)
      | cons c cs =>
        exact ⟨c, _, rfl, digit_not_space (digit_of_numeric hM.1 c (List.mem_cons_self ..))⟩
    · exact ⟨'v', _, rfl, by decide⟩
    · exact ⟨'V', _, rfl, by decide⟩
  obtain ⟨c, tail, e, hc⟩ := head
  simp [e, hc]

end Components

theorem heuristicCaretChecksUpperBound : Deps.Spec.heuristicCaretChecksUpperBound := by
  intro bound satisfies g u w M m p n q hg hu hw hM hm hp hn hq
  have wild : truncateAtWildcard [M, m, p] = [M, m, p] := by
    simp [truncateAtWildcard, not_wildcard hM, not_wildcard hm, not_wildcard hp]
  have iM : increment (natOf M) = some (natOf M + 1) := by simp [increment, hM.2]
  have im : increment (natOf m) = some (natOf m + 1) := by simp [increment, hm.2]
  have ip : increment (natOf p) = some (natOf p + 1) := by simp [increment, hp.2]
  simp only [upToDate, caretAdmits, trimmed_prefixed hg hu hM, not_compound_prefixed hu hM hm hp,
    caretComponents_dotted hu hM hm hp, caretComponents_dotted hw hM hn hq,
    beq_self_eq_true, Bool.or_true, Bool.not_true, Bool.false_eq_true, ite_false, wild,
    List.isEmpty_cons, parse_three hM hm hp, parse_three hM hn hq, Option.getD_some]
  have self : ∀ x : Nat, compare x x = .eq := fun x => Nat.compare_eq_eq.mpr rfl
  have major : compare (natOf M) (natOf M + 1) = .lt :=
    Nat.compare_eq_lt.mpr (Nat.lt_succ_self _)
  cases bound
  case nextBreaking =>
    simp only [CaretBound.upper, CaretBelow]
    by_cases hA : natOf M = 0
    · simp only [hA, ite_true, im, Option.map_some, Option.all_some, cmpTriple, self,
        Ordering.then, beq_iff_eq, Nat.lt_irrefl, false_or]
      cases h : compare (natOf n) (natOf m + 1) with
      | lt =>
        have := Nat.compare_eq_lt.mp h
        simp only [true_iff]
        omega
      | eq =>
        have := Nat.compare_eq_eq.mp h
        cases h0 : compare (natOf q) 0 with
        | lt => exact absurd (Nat.compare_eq_lt.mp h0) (Nat.not_lt_zero _)
        | eq => simp only [reduceCtorEq, false_iff]; omega
        | gt => simp only [reduceCtorEq, false_iff]; omega
      | gt =>
        have := Nat.compare_eq_gt.mp h
        simp only [reduceCtorEq, false_iff]
        omega
    · simp only [hA, ite_false, iM, Option.map_some, Option.all_some, cmpTriple, major,
        Ordering.then, beq_self_eq_true, true_iff]
      omega
  simp only [CaretBound.upper, CaretBelow]
  by_cases hA : natOf M = 0
  · by_cases hB : natOf m = 0
    · have bound : upperBound ⟨natOf M, natOf m, natOf p⟩ [M, m, p].length
          = some ⟨natOf M, natOf m, natOf p + 1⟩ := by
        by_cases hC : natOf p = 0
        · simp [upperBound, List.findIdx?_cons, hA, hB, hC, increment]
        · have i : increment (natOf p) = some (natOf p + 1) := ip
          simp [upperBound, List.findIdx?_cons, hA, hB, hC, i]
      rw [bound]
      simp only [Option.all_some, cmpTriple, hA, hB, self, Ordering.then, beq_iff_eq]
      cases h : compare (natOf n) 0 with
      | lt => exact absurd (Nat.compare_eq_lt.mp h) (Nat.not_lt_zero _)
      | eq =>
        have := Nat.compare_eq_eq.mp h
        simp only [Nat.compare_eq_lt, true_and]
        omega
      | gt =>
        have := Nat.compare_eq_gt.mp h
        simp only [reduceCtorEq, false_iff, true_and]
        omega
    · have bound : upperBound ⟨natOf M, natOf m, natOf p⟩ [M, m, p].length
          = some ⟨natOf M, natOf m + 1, 0⟩ := by
        simp [upperBound, List.findIdx?_cons, hA, hB, im]
      rw [bound]
      simp only [Option.all_some, cmpTriple, hA, self, Ordering.then, beq_iff_eq]
      cases h : compare (natOf n) (natOf m + 1) with
      | lt =>
        have := Nat.compare_eq_lt.mp h
        simp only [true_iff]
        omega
      | eq =>
        have := Nat.compare_eq_eq.mp h
        cases h0 : compare (natOf q) 0 with
        | lt => exact absurd (Nat.compare_eq_lt.mp h0) (Nat.not_lt_zero _)
        | eq => simp only [reduceCtorEq, false_iff]; omega
        | gt => simp only [reduceCtorEq, false_iff]; omega
      | gt =>
        have := Nat.compare_eq_gt.mp h
        simp only [reduceCtorEq, false_iff]
        omega
  · have bound : upperBound ⟨natOf M, natOf m, natOf p⟩ [M, m, p].length
        = some ⟨natOf M + 1, 0, 0⟩ := by
      simp [upperBound, List.findIdx?_cons, hA, iM]
    rw [bound]
    simp only [Option.all_some, cmpTriple, major, Ordering.then, beq_self_eq_true, true_iff]
    omega

theorem heuristicCaretOtherMajor : Deps.Spec.heuristicCaretOtherMajor := by
  intro bound satisfies g u w M m p N n q hg hu hw hM hm hp hN hn hq ne
  have trimmed := trimmed_prefixed (m := m) (p := p) hg hu hM
  simp [upToDate, caretAdmits, trimmed, not_compound_prefixed hu hM hm hp,
    caretComponents_dotted hu hM hm hp, caretComponents_dotted hw hN hn hq, not_wildcard hM,
    beq_false_of_ne ne]

end Deps.Proofs
