import Deps.Model.Interval
import Deps.Spec.Maven
import Deps.Proofs.Order

/-!
# Lemmas about bracket intervals

Character facts, how `parse_interval` reads one group, what the requirement-shape recognisers
accept, and that `interval::contains` decides `Spec.InRange`.
-/

namespace Deps.Proofs

open Deps.Model Deps.Spec

section Chars

theorem alnum_bounds {c : Char} (h : c.isAlphanum = true) : 48 ≤ c.toNat ∧ c.toNat ≤ 122 := by
  simp only [Char.isAlphanum, Char.isAlpha, Char.isUpper, Char.isLower, Char.isDigit,
    Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, ge_iff_le, UInt32.le_iff_toNat_le] at h
  have e : c.val.toNat = c.toNat := rfl
  have hA : ('A' : Char).val.toNat = 65 := rfl
  have hZ : ('Z' : Char).val.toNat = 90 := rfl
  have ha : ('a' : Char).val.toNat = 97 := rfl
  have hz : ('z' : Char).val.toNat = 122 := rfl
  have h0 : ('0' : Char).val.toNat = 48 := rfl
  have h9 : ('9' : Char).val.toNat = 57 := rfl
  omega

theorem digit_bounds {c : Char} (h : c.isDigit = true) : 48 ≤ c.toNat ∧ c.toNat ≤ 57 := by
  simp only [Char.isDigit, Bool.and_eq_true, decide_eq_true_eq, ge_iff_le,
    UInt32.le_iff_toNat_le] at h
  have e : c.val.toNat = c.toNat := rfl
  have h0 : ('0' : Char).val.toNat = 48 := rfl
  have h9 : ('9' : Char).val.toNat = 57 := rfl
  omega

theorem digit_not_alpha {c : Char} (h : c.isDigit = true) : c.isAlpha = false := by
  have b := digit_bounds h
  cases alpha : c.isAlpha with
  | false => rfl
  | true =>
    simp only [Char.isAlpha, Char.isUpper, Char.isLower, Bool.or_eq_true, Bool.and_eq_true,
      decide_eq_true_eq, ge_iff_le, UInt32.le_iff_toNat_le] at alpha
    have e : c.val.toNat = c.toNat := rfl
    have hA : ('A' : Char).val.toNat = 65 := rfl
    have hZ : ('Z' : Char).val.toNat = 90 := rfl
    have ha : ('a' : Char).val.toNat = 97 := rfl
    have hz : ('z' : Char).val.toNat = 122 := rfl
    omega

theorem alnum_of_digit {c : Char} (h : c.isDigit = true) : c.isAlphanum = true := by
  simp [Char.isAlphanum, h]

theorem not_space_of_bounds {c : Char} (h : 33 ≤ c.toNat ∧ c.toNat ≤ 126) :
    isSpace c = false := by
  simp only [isSpace, Bool.or_eq_false_iff, Bool.and_eq_false_iff, decide_eq_false_iff_not,
    beq_eq_false_iff_ne]
  omega

theorem alnum_not_space {c : Char} (h : c.isAlphanum = true) : isSpace c = false := by
  have := alnum_bounds h
  exact not_space_of_bounds (by omega)

theorem digit_not_space {c : Char} (h : c.isDigit = true) : isSpace c = false :=
  alnum_not_space (alnum_of_digit h)

/-- A digit is none of the characters that are not digits. -/
theorem digit_ne {c x : Char} (h : c.isDigit = true) (hx : x.isDigit = false) : c ≠ x := by
  rintro rfl
  rw [hx] at h
  exact Bool.false_ne_true h

theorem numeric_mem {s : Str} (h : isNumeric s = true) : s ≠ [] ∧ ∀ c ∈ s, c.isDigit = true := by
  simpa [isNumeric] using h

theorem digits_ne {s : Str} (h : isNumeric s = true) {x : Char} (hx : x.isDigit = false) :
    ∀ c ∈ s, c ≠ x :=
  fun c hc => digit_ne ((numeric_mem h).2 c hc) hx

end Chars

section Plain

/-- A character of `isPlain` text. -/
def plainChar (c : Char) : Bool :=
  c.isAlphanum || c == '.' || c == '-'

theorem plain_mem {a : Str} (h : isPlain a = true) : a ≠ [] ∧ ∀ c ∈ a, plainChar c = true := by
  simp only [isPlain, Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff,
    List.all_eq_true] at h
  exact h

theorem plainChar_not_space {c : Char} (h : plainChar c = true) : isSpace c = false := by
  simp only [plainChar, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with (h | rfl) | rfl
  · exact alnum_not_space h
  · decide
  · decide

theorem plainChar_ne {c x : Char} (h : plainChar c = true) (hx : plainChar x = false) : c ≠ x := by
  rintro rfl
  rw [hx] at h
  exact Bool.false_ne_true h

theorem plain_trim {a : Str} (h : isPlain a = true) : trim a = a :=
  trim_of_no_space fun c hc => plainChar_not_space ((plain_mem h).2 c hc)

theorem plain_no_bracket {a : Str} (h : isPlain a = true) : ∀ c ∈ a, isBracket c = false := by
  intro c hc
  have p := (plain_mem h).2 c hc
  have ne : ∀ x, plainChar x = false → (c == x) = false := fun x hx =>
    beq_false_of_ne (plainChar_ne p hx)
  simp [isBracket, ne '[' (by decide), ne ']' (by decide), ne '(' (by decide),
    ne ')' (by decide)]

theorem plain_not_mem {a : Str} (h : isPlain a = true) {x : Char} (hx : plainChar x = false) :
    ∀ c ∈ a, c ≠ x :=
  fun c hc => plainChar_ne ((plain_mem h).2 c hc) hx

theorem plain_isEmpty {a : Str} (h : isPlain a = true) : a.isEmpty = false := by
  simpa using (plain_mem h).1

end Plain

section Group

def isOpener (c : Char) : Prop := c = '[' ∨ c = '('

def isCloser (c : Char) : Prop := c = ']' ∨ c = ')'

theorem opener_not_space {c : Char} (h : isOpener c) : isSpace c = false := by
  rcases h with rfl | rfl <;> decide

theorem closer_not_space {c : Char} (h : isCloser c) : isSpace c = false := by
  rcases h with rfl | rfl <;> decide

/-- One side of an interval, as `parse_interval` reads it. -/
def edgeOf (side : Str) (inclusive : Bool) : Edge :=
  if (trim side).isEmpty then .open
  else if inclusive then .incl (trim side) else .excl (trim side)

/-- What stands between the brackets, as `parse_interval` reads it. -/
def innerRange (cmp : Str → Str → Ordering) (o c : Char) (inner : Str) : Option Range :=
  match splitOnce ',' inner with
  | some (lo, hi) =>
    if hi.contains ',' then none
    else rangeFromEdges cmp (edgeOf lo (o == '[')) (edgeOf hi (c == ']'))
  | none =>
    if (trim inner).isEmpty || !(o == '[' && c == ']') then none
    else some (.exact (trim inner))

theorem trim_group {o c : Char} {inner : Str} (ho : isOpener o) (hc : isCloser c) :
    trim (o :: (inner ++ [c])) = o :: (inner ++ [c]) := by
  have := trim_around (before := []) (after := []) (body := inner) (o := o) (c := c)
    (by simp) (by simp) (opener_not_space ho) (closer_not_space hc)
  simpa using this

theorem parseInterval_group (cmp : Str → Str → Ordering) {o c : Char} {inner : Str}
    (ho : isOpener o) (hc : isCloser c) (free : ∀ x ∈ inner, isBracket x = false) :
    parseInterval cmp (o :: (inner ++ [c])) = innerRange cmp o c inner := by
  have no : inner.any isBracket = false := by
    simpa [List.any_eq_false] using free
  have brackets : (!(o == '[' || o == '(') || !(c == ']' || c == ')')) = false := by
    rcases ho with rfl | rfl <;> rcases hc with rfl | rfl <;> decide
  unfold parseInterval
  rw [trim_group ho hc]
  simp only [List.reverse_append, List.reverse_singleton, List.singleton_append,
    List.reverse_reverse, brackets, no, Bool.false_eq_true, ite_false]
  rfl

theorem rangeFromEdges_isSome (cmp : Str → Str → Ordering) {l u : Edge}
    (h : ¬(l = .open ∧ u = .open)) : ∃ range, rangeFromEdges cmp l u = some range := by
  cases l <;> cases u <;> simp_all [rangeFromEdges]

theorem edgeOf_open {side : Str} {inclusive : Bool} :
    edgeOf side inclusive = .open ↔ (trim side).isEmpty = true := by
  unfold edgeOf
  cases h : (trim side).isEmpty <;> cases inclusive <;> simp

theorem splitOnP_two_le {s a b : Str} (h : splitOnce ',' s = some (a, b)) :
    2 ≤ (splitOnP (· == ',') s).length := by
  obtain ⟨rfl, free⟩ := splitOnce_spec h
  rw [splitOnP_first (fun c hc => beq_false_of_ne (free c hc)) rfl]
  have := List.length_pos_iff.mpr (splitOnP_ne_nil (· == ',') b)
  simp only [List.length_cons]
  omega

/-- A group at the head of a text: its brackets, a bracket-free inside, and a parse. -/
structure IsGroup (cmp : Str → Str → Ordering) (o c : Char) (inner : Str) : Prop where
  opener : isOpener o
  closer : isCloser c
  free : ∀ x ∈ inner, isBracket x = false
  parses : ∃ range, parseInterval cmp (o :: (inner ++ [c])) = some range

theorem mem_takeWhile {p : Char → Bool} {l : Str} {x : Char} (h : x ∈ l.takeWhile p) :
    p x = true := by
  induction l with
  | nil => simp at h
  | cons y ys ih =>
    by_cases hy : p y = true
    · rw [List.takeWhile_cons_of_pos hy] at h
      rcases List.mem_cons.mp h with rfl | h
      · exact hy
      · exact ih h
    · rw [List.takeWhile_cons_of_neg hy] at h
      simp at h

theorem takeGroup_spec (cmp : Str → Str → Ordering) {accepts : Str → Bool}
    (nonempty : accepts [] = false) {s tail : Str} (h : takeGroup accepts s = some tail) :
    ∃ o c inner, s = o :: (inner ++ [c]) ++ tail ∧ IsGroup cmp o c inner := by
  cases s with
  | nil => simp [takeGroup] at h
  | cons o body =>
    simp only [takeGroup] at h
    split at h
    · simp at h
    rename_i openerOk
    have ho : isOpener o := by
      simpa [isOpener, -not_or, Decidable.imp_iff_not_or] using openerOk
    split at h
    case h_2 => simp at h
    rename_i c rest split
    split at h
    · simp at h
    rename_i closerOk
    have hc : isCloser c := by
      simpa [isCloser, -not_or, Decidable.imp_iff_not_or] using closerOk
    simp only [Option.ite_none_right_eq_some] at h
    obtain ⟨ok, result⟩ := h
    cases result
    generalize hinner : body.takeWhile (fun c => !isBracket c) = inner at ok
    have free : ∀ x ∈ inner, isBracket x = false := by
      intro x hx
      rw [← hinner] at hx
      simpa using mem_takeWhile hx
    have shape : body = inner ++ c :: tail := by
      rw [← hinner, ← split]
      exact List.takeWhile_append_dropWhile.symm
    refine ⟨o, c, inner, by simp [shape], ho, hc, free, ?_⟩
    rw [parseInterval_group cmp ho hc free]
    unfold innerRange
    cases first : splitOnce ',' inner with
    | none =>
      rw [splitOnP_none fun x hx => beq_false_of_ne (splitOnce_eq_none first x hx)] at ok
      simp only [List.map_cons, List.map_nil, Bool.and_eq_true] at ok
      obtain ⟨⟨eo, ec⟩, acc⟩ := ok
      have full : (trim inner).isEmpty = false := by
        cases he : (trim inner).isEmpty with
        | false => rfl
        | true =>
          rw [List.isEmpty_iff] at he
          rw [he, nonempty] at acc
          exact absurd acc Bool.false_ne_true
      exact ⟨.exact (trim inner), by simp [full, eo, ec]⟩
    | some pair =>
      obtain ⟨lo, hi⟩ := pair
      obtain ⟨eq, freeLo⟩ := splitOnce_spec first
      rw [eq, splitOnP_first (fun x hx => beq_false_of_ne (freeLo x hx)) rfl] at ok
      cases second : splitOnce ',' hi with
      | some pair =>
        have two := splitOnP_two_le second
        revert ok two
        generalize splitOnP (· == ',') hi = pieces
        intro ok two
        match pieces, two with
        | _ :: _ :: _, _ => simp at ok
      | none =>
        have freeHi := splitOnce_eq_none second
        rw [splitOnP_none fun x hx => beq_false_of_ne (freeHi x hx)] at ok
        simp only [List.map_cons, List.map_nil, Bool.and_eq_true] at ok
        have noComma : hi.contains ',' = false := by
          rw [List.contains_eq_mem, decide_eq_false_iff_not]
          exact fun mem => freeHi _ mem rfl
        simp only [noComma, Bool.false_eq_true, ite_false]
        refine rangeFromEdges_isSome cmp fun ⟨l, u⟩ => ?_
        rw [edgeOf_open] at l u
        simp [l, u] at ok

theorem countFrom_pos {accepts : Str → Bool} {fuel n : Nat} {s : Str}
    (h : countFrom accepts fuel s = some n) : 0 < n := by
  cases fuel with
  | zero => simp [countFrom] at h
  | succ fuel =>
    simp only [countFrom] at h
    split at h
    · simp at h
    split at h
    · cases h; omega
    · obtain ⟨m, _, rfl⟩ := Option.map_eq_some_iff.mp h
      omega
    · simp at h

end Group

section Contains

theorem admitsAtOrBelow_iff (cmp : Str → Str → Ordering) (v : Str) (e : Edge) :
    admitsAtOrBelow cmp v e = true ↔ AboveEdge cmp v e := by
  cases e <;> simp [admitsAtOrBelow, AboveEdge]

theorem admitsAtOrAbove_iff (cmp : Str → Str → Ordering) (v : Str) (e : Edge) :
    admitsAtOrAbove cmp v e = true ↔ BelowEdge cmp v e := by
  cases e <;> simp [admitsAtOrAbove, BelowEdge]

theorem rangeContains_iff (cmp : Str → Str → Ordering) (v : Str) (range : Range) :
    rangeContains cmp v range = true ↔ InRange cmp v range := by
  cases range <;>
    simp [rangeContains, InRange, admitsAtOrBelow_iff, admitsAtOrAbove_iff]

end Contains

section Shapes

variable (cmp : Str → Str → Ordering) {a b : Str}

theorem parseInterval_pin (ha : isPlain a = true) :
    parseInterval cmp (pinText a) = some (.exact a) := by
  show parseInterval cmp ('[' :: (a ++ [']'])) = _
  rw [parseInterval_group cmp (.inl rfl) (.inl rfl) (plain_no_bracket ha)]
  simp [innerRange, splitOnce_none (plain_not_mem ha (x := ',') (by decide)), plain_trim ha,
    plain_isEmpty ha]

theorem minimumText_shape (i : Bool) (a : Str) :
    minimumText i a = (if i then '[' else '(') :: ((a ++ [',']) ++ [')']) := by
  simp [minimumText]

theorem edgeOf_plain (ha : isPlain a = true) (i : Bool) :
    edgeOf a i = if i then .incl a else .excl a := by
  simp [edgeOf, plain_trim ha, plain_isEmpty ha]

theorem edgeOf_nil (i : Bool) : edgeOf [] i = .open := by
  cases i <;> decide

theorem opener_of (i : Bool) : isOpener (if i then '[' else '(') := by
  cases i <;> simp [isOpener]

theorem closer_of (i : Bool) : isCloser (if i then ']' else ')') := by
  cases i <;> simp [isCloser]

theorem opener_eq (i : Bool) : ((if i then '[' else '(') == '[') = i := by
  cases i <;> decide

theorem closer_eq (i : Bool) : ((if i then ']' else ')') == ']') = i := by
  cases i <;> decide

theorem free_comma {x : Char} (h : x ∈ [',']) : isBracket x = false := by
  rw [List.mem_singleton] at h
  subst h
  decide

theorem parseInterval_minimum (ha : isPlain a = true) (i : Bool) :
    parseInterval cmp (minimumText i a) =
      some (.interval (if i then .incl a else .excl a) .open) := by
  have free : ∀ x ∈ a ++ [','], isBracket x = false := fun x hx =>
    (List.mem_append.mp hx).elim (plain_no_bracket ha x) free_comma
  rw [minimumText_shape, parseInterval_group cmp (opener_of i) (.inr rfl) free, innerRange,
    splitOnce_first (b := []) (plain_not_mem ha (by decide))]
  simp only [List.contains_nil, Bool.false_eq_true, ite_false, edgeOf_plain ha, edgeOf_nil,
    opener_eq]
  cases i <;> rfl

theorem maximumText_shape (i : Bool) (b : Str) :
    maximumText i b = '(' :: ((',' :: b) ++ [if i then ']' else ')']) := by
  simp [maximumText]

theorem contains_comma_plain (ha : isPlain a = true) : a.contains ',' = false := by
  rw [List.contains_eq_mem, decide_eq_false_iff_not]
  exact fun mem => plain_not_mem ha (x := ',') (by decide) _ mem rfl

theorem maximum_free (hb : isPlain b = true) : ∀ x ∈ ',' :: b, isBracket x = false := by
  intro x hx
  rcases List.mem_cons.mp hx with rfl | hx
  · decide
  · exact plain_no_bracket hb x hx

theorem parseInterval_maximum (hb : isPlain b = true) (i : Bool) :
    parseInterval cmp (maximumText i b) =
      some (.interval .open (if i then .incl b else .excl b)) := by
  rw [maximumText_shape, parseInterval_group cmp (.inr rfl) (closer_of i) (maximum_free hb),
    innerRange]
  have split : splitOnce ',' (',' :: b) = some ([], b) := by simp [splitOnce]
  rw [split]
  simp only [contains_comma_plain hb, Bool.false_eq_true, ite_false, edgeOf_plain hb, edgeOf_nil,
    closer_eq]
  cases i <;> rfl

theorem betweenText_shape (i j : Bool) (a b : Str) :
    betweenText i j a b =
      (if i then '[' else '(') :: ((a ++ ',' :: b) ++ [if j then ']' else ')']) := by
  simp [betweenText]

theorem between_free (ha : isPlain a = true) (hb : isPlain b = true) :
    ∀ x ∈ a ++ ',' :: b, isBracket x = false := fun x hx =>
  (List.mem_append.mp hx).elim (plain_no_bracket ha x) (maximum_free hb x)

theorem parseInterval_between (ha : isPlain a = true) (hb : isPlain b = true)
    (lt : cmp a b = .lt) (i j : Bool) :
    parseInterval cmp (betweenText i j a b) =
      some (.interval (if i then .incl a else .excl a) (if j then .incl b else .excl b)) := by
  rw [betweenText_shape, parseInterval_group cmp (opener_of i) (closer_of j)
    (between_free ha hb), innerRange, splitOnce_first (plain_not_mem ha (by decide))]
  simp only [contains_comma_plain hb, Bool.false_eq_true, ite_false, edgeOf_plain ha,
    edgeOf_plain hb, opener_eq, closer_eq]
  cases i <;> cases j <;> simp [rangeFromEdges, lt]

end Shapes

end Deps.Proofs
