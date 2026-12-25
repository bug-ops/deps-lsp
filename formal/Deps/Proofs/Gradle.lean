import Deps.Spec.Gradle
import Deps.Proofs.Order
import Deps.Proofs.Interval
import Deps.Proofs.Maven

/-!
# Proofs for `Deps.Spec.Gradle`

`GradleAux` holds what only these proofs use: the segment comparison, what recognised text can
contain, and how a single interval is evaluated.
-/

namespace Deps.Proofs

open Deps.Model Deps.Model.Gradle Deps.Spec

namespace GradleAux

section Segments

theorem segments_eq_iff (x y : List Nat) : cmpSegments x y = some .eq ↔ x = y := by
  induction x generalizing y with
  | nil => cases y <;> simp [cmpSegments]
  | cons a as ih =>
    cases y with
    | nil => simp [cmpSegments]
    | cons b bs =>
      cases h : compare a b with
      | lt =>
        have : a < b := Nat.compare_eq_lt.mp h
        simp only [cmpSegments, h, Option.some.injEq, reduceCtorEq, List.cons.injEq, false_iff]
        omega
      | eq =>
        have : a = b := Nat.compare_eq_eq.mp h
        simp [cmpSegments, ih, this]
      | gt =>
        have : b < a := Nat.compare_eq_gt.mp h
        simp only [cmpSegments, h, Option.some.injEq, reduceCtorEq, List.cons.injEq, false_iff]
        omega

theorem segments_swap (x y : List Nat) :
    cmpSegments x y = (cmpSegments y x).map Ordering.swap := by
  induction x generalizing y with
  | nil => cases y <;> rfl
  | cons a as ih =>
    cases y with
    | nil => rfl
    | cons b bs =>
      have flip : compare b a = (compare a b).swap := (Nat.compare_swap a b).symm
      cases h : compare a b with
      | lt => simp [cmpSegments, flip, h, Ordering.swap]
      | eq =>
        simp only [cmpSegments, flip, h, Ordering.swap]
        exact ih bs
      | gt => simp [cmpSegments, flip, h, Ordering.swap]

theorem segments_lt_iff (x y : List Nat) :
    cmpSegments x y = some .lt ↔ BelowAtFirstDifference x y := by
  induction x generalizing y with
  | nil =>
    have no : ¬BelowAtFirstDifference [] y := by
      rintro ⟨shared, m, n, xs, ys, h, -, -⟩
      simp at h
    cases y <;> simp [cmpSegments, no]
  | cons a as ih =>
    cases y with
    | nil =>
      have no : ¬BelowAtFirstDifference (a :: as) [] := by
        rintro ⟨shared, m, n, xs, ys, -, h, -⟩
        simp at h
      simp [cmpSegments, no]
    | cons b bs =>
      have split : BelowAtFirstDifference (a :: as) (b :: bs) ↔
          a < b ∨ (a = b ∧ BelowAtFirstDifference as bs) := by
        constructor
        · rintro ⟨shared, m, n, xs, ys, hx, hy, lt⟩
          cases shared with
          | nil =>
            injection hx with hx _
            injection hy with hy _
            exact .inl (by omega)
          | cons d rest =>
            injection hx with ha hx
            injection hy with hb hy
            exact .inr ⟨ha.trans hb.symm, rest, m, n, xs, ys, hx, hy, lt⟩
        · rintro (lt | ⟨rfl, shared, m, n, xs, ys, hx, hy, lt⟩)
          · exact ⟨[], a, b, as, bs, rfl, rfl, lt⟩
          · exact ⟨a :: shared, m, n, xs, ys, by simp [hx], by simp [hy], lt⟩
      rw [split]
      cases h : compare a b with
      | lt =>
        have : a < b := Nat.compare_eq_lt.mp h
        simp [cmpSegments, h, this]
      | eq =>
        have : a = b := Nat.compare_eq_eq.mp h
        simp [cmpSegments, ih, this]
      | gt =>
        have : b < a := Nat.compare_eq_gt.mp h
        have no : ¬a < b := by omega
        have ne : a ≠ b := by omega
        simp [cmpSegments, h, no, ne]

theorem segments_gt_iff (x y : List Nat) :
    cmpSegments x y = some .gt ↔ BelowAtFirstDifference y x := by
  rw [← segments_lt_iff, segments_swap x y]
  cases cmpSegments y x with
  | none => simp
  | some o => cases o <;> simp [Ordering.swap]

theorem properPrefix_cons (a : Nat) (x y : List Nat) :
    ProperPrefix (a :: x) (a :: y) ↔ ProperPrefix x y := by
  simp [ProperPrefix, List.cons_prefix_cons]

theorem not_properPrefix_of_ne {a b : Nat} (h : a ≠ b) (x y : List Nat) :
    ¬ProperPrefix (a :: x) (b :: y) :=
  fun p => h (List.cons_prefix_cons.mp p.1).1

theorem segments_none_iff (x y : List Nat) :
    cmpSegments x y = none ↔ ProperPrefix x y ∨ ProperPrefix y x := by
  induction x generalizing y with
  | nil => cases y <;> simp [cmpSegments, ProperPrefix]
  | cons a as ih =>
    cases y with
    | nil => simp [cmpSegments, ProperPrefix]
    | cons b bs =>
      cases h : compare a b with
      | lt =>
        have lt : a < b := Nat.compare_eq_lt.mp h
        have ne : a ≠ b := by omega
        simp [cmpSegments, h, not_properPrefix_of_ne ne, not_properPrefix_of_ne ne.symm]
      | eq =>
        have e : a = b := Nat.compare_eq_eq.mp h
        subst e
        simp only [cmpSegments, h, properPrefix_cons]
        exact ih bs
      | gt =>
        have gt : b < a := Nat.compare_eq_gt.mp h
        have ne : a ≠ b := by omega
        simp [cmpSegments, h, not_properPrefix_of_ne ne, not_properPrefix_of_ne ne.symm]

theorem segments_lt_trans (x y z : List Nat) (h₁ : cmpSegments x y = some .lt)
    (h₂ : cmpSegments y z = some .lt) : cmpSegments x z = some .lt := by
  rw [segments_lt_iff] at h₁ h₂ ⊢
  obtain ⟨p, m, n, xs, ys, hx, hy, lt⟩ := h₁
  obtain ⟨q, k, l, ys', zs, hy', hz, lt'⟩ := h₂
  subst hx hz
  rw [hy] at hy'
  clear hy
  induction p generalizing q y with
  | nil =>
    cases q with
    | nil =>
      injection hy' with e _
      exact ⟨[], m, l, xs, zs, rfl, rfl, by omega⟩
    | cons d rest =>
      injection hy' with e _
      exact ⟨[], m, d, xs, rest ++ l :: zs, rfl, rfl, by omega⟩
  | cons c p ih =>
    cases q with
    | nil =>
      injection hy' with e _
      exact ⟨[], c, l, p ++ m :: xs, zs, rfl, rfl, by omega⟩
    | cons d rest =>
      injection hy' with e hy'
      subst e
      obtain ⟨s, i, j, is, js, hx, hz, lt''⟩ := ih y rest hy'
      exact ⟨c :: s, i, j, is, js, by simp [hx], by simp [hz], lt''⟩

end Segments

section Text

theorem trimEnd_prefix (s : Str) : trimEnd s <+: s := by
  have h : trimStart s.reverse <:+ s.reverse := List.dropWhile_suffix isSpace
  have := List.reverse_prefix.mpr h
  rwa [List.reverse_reverse] at this

theorem trimEnd_eq_self {s : Str} (last : ∀ c, s.getLast? = some c → isSpace c = false) :
    trimEnd s = s := by
  have h : trimStart s.reverse = s.reverse := by
    cases e : s.reverse with
    | nil => rfl
    | cons c cs =>
      have solid : isSpace c = false :=
        last c (by rw [← List.head?_reverse, e]; rfl)
      simp [trimStart, solid]
  rw [trimEnd, h, List.reverse_reverse]

theorem trimEnd_around (a b : Str) {c : Char} (h : isSpace c = false) :
    trimEnd (a ++ c :: b) = a ++ c :: trimEnd b := by
  have rev : (a ++ c :: b).reverse = b.reverse ++ c :: a.reverse := by simp
  have drop : trimStart (b.reverse ++ c :: a.reverse) =
      trimStart b.reverse ++ c :: a.reverse := by
    simp only [trimStart, List.dropWhile_append]
    split
    · rename_i empty
      rw [List.isEmpty_iff] at empty
      simp [empty, h]
    · rfl
  rw [trimEnd, rev, drop, trimEnd]
  simp

theorem mem_trimStart {s : Str} {x : Char} (h : x ∈ s) (solid : isSpace x = false) :
    x ∈ trimStart s := by
  induction s with
  | nil => exact h
  | cons c cs ih =>
    by_cases space : isSpace c = true
    · rcases List.mem_cons.mp h with rfl | h
      · rw [solid] at space
        exact absurd space Bool.false_ne_true
      · simpa [trimStart, space] using ih h
    · simpa [trimStart, space] using h

theorem mem_trim {s : Str} {x : Char} (h : x ∈ s) (solid : isSpace x = false) : x ∈ trim s := by
  unfold trim
  rw [List.mem_reverse]
  exact mem_trimStart (by rw [List.mem_reverse]; exact mem_trimStart h solid) solid

theorem mem_splitOnP {p : Char → Bool} {s : Str} {x : Char} (h : x ∈ s) (other : p x = false) :
    ∃ piece ∈ splitOnP p s, x ∈ piece := by
  induction s with
  | nil => simp at h
  | cons c cs ih =>
    cases rest : splitOnP p cs with
    | nil => exact absurd rest (splitOnP_ne_nil p cs)
    | cons first more =>
      by_cases sep : p c = true
      · rcases List.mem_cons.mp h with rfl | h
        · rw [other] at sep
          exact absurd sep Bool.false_ne_true
        obtain ⟨piece, mem, inside⟩ := ih h
        rw [splitOnP_cons_sep sep]
        exact ⟨piece, List.mem_cons_of_mem _ mem, inside⟩
      · rw [splitOnP_cons_other (by simpa using sep) rest]
        rcases List.mem_cons.mp h with rfl | h
        · exact ⟨_, List.mem_cons_self .., List.mem_cons_self ..⟩
        obtain ⟨piece, mem, inside⟩ := ih h
        rw [rest] at mem
        rcases List.mem_cons.mp mem with rfl | mem
        · exact ⟨_, List.mem_cons_self .., List.mem_cons_of_mem _ inside⟩
        · exact ⟨piece, List.mem_cons_of_mem _ mem, inside⟩

theorem splitStrict_some {s a b : Str} (h : splitStrict s = some (a, b)) :
    s = a ++ '!' :: '!' :: b := by
  induction s generalizing a with
  | nil => simp [splitStrict] at h
  | cons c cs ih =>
    unfold splitStrict at h
    split at h
    · rename_i marker
      rw [Bool.and_eq_true, beq_iff_eq, beq_iff_eq] at marker
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      cases cs with
      | nil => simp at marker
      | cons d ds =>
        simp only [List.head?_cons, Option.some.injEq] at marker
        simp [marker.1, marker.2]
    · simp only [Option.map_eq_some_iff, Prod.mk.injEq, Prod.exists] at h
      obtain ⟨x, y, found, rfl, rfl⟩ := h
      rw [ih found]
      rfl

theorem splitStrict_none {s : Str} (h : '!' ∉ s) : splitStrict s = none := by
  cases e : splitStrict s with
  | none => rfl
  | some pair =>
    refine absurd ?_ h
    rw [splitStrict_some (a := pair.1) (b := pair.2) e]
    simp

theorem splitStrict_first {a : Str} (h : '!' ∉ a) (b : Str) :
    splitStrict (a ++ '!' :: '!' :: b) = some (a, b) := by
  induction a with
  | nil => simp [splitStrict]
  | cons c cs ih =>
    rw [List.mem_cons, not_or] at h
    have ne : (c == '!') = false := beq_false_of_ne (Ne.symm h.1)
    simp [splitStrict, ne, ih h.2]

theorem stripStrict_plain {s : Str} (h : '!' ∉ s) : stripStrict s = s := by
  unfold stripStrict
  rw [splitStrict_none fun mem => h ((trimEnd_prefix s).subset mem)]

theorem stripStrict_subset (r : Str) : ∀ x ∈ stripStrict r, x ∈ r := by
  intro x hx
  unfold stripStrict at hx
  split at hx
  · rename_i strictly preferred found
    refine (trimEnd_prefix r).subset ?_
    rw [splitStrict_some found]
    exact List.mem_append_left _ ((trimEnd_prefix strictly).subset hx)
  · exact hx

theorem stripLast_some (p : Str) (c : Char) : stripLast c (p ++ [c]) = some p := by
  simp [stripLast]

theorem stripLast_none {s : Str} {c : Char} (h : s.getLast? ≠ some c) : stripLast c s = none := by
  unfold stripLast
  cases e : s.reverse with
  | nil => rfl
  | cons d rest =>
    have last : s.getLast? = some d := by rw [← List.head?_reverse, e]; rfl
    have ne : (d == c) = false := beq_false_of_ne fun same => h (same ▸ last)
    simp [ne]

theorem not_snapshot {s : Str} {c : Char} (h : s.getLast? = some c) (ne : c ≠ 'T') :
    Maven.isSnapshot s = false := by
  cases e : Maven.isSnapshot s with
  | false => rfl
  | true =>
    rw [Maven.isSnapshot, List.isSuffixOf_iff_suffix] at e
    obtain ⟨front, shape⟩ := e
    rw [← shape, List.getLast?_append] at h
    exact absurd (Option.some.inj h).symm ne

end Text

section Recognised

theorem named_no_dollar {t : Str} (h : isNamedVersion t = true) : '$' ∉ t := by
  intro mem
  simp only [isNamedVersion, isVersionToken, Bool.and_eq_true, List.all_eq_true] at h
  obtain ⟨⟨_, _, token⟩, _⟩ := h
  exact absurd (token _ mem) (by decide)

theorem named_not_latest {t : Str} (h : isNamedVersion t = true) : isLatest t = false := by
  cases e : isLatest t with
  | false => rfl
  | true =>
    simp only [isLatest, Bool.or_eq_true, beq_iff_eq, List.isPrefixOf_iff_prefix] at e
    simp only [isNamedVersion, Bool.and_eq_true, Bool.not_eq_true', Bool.or_eq_false_iff] at h
    obtain ⟨⟨⟨⟨⟨whole, _⟩, head⟩, _⟩, _⟩, _⟩ := h
    rcases e with rfl | ⟨rest, rfl⟩
    · exact absurd whole (by decide)
    · rw [List.map_append] at head
      have low : ['l', 'a', 't', 'e', 's', 't', '.'].map Char.toLower =
          ['l', 'a', 't', 'e', 's', 't', '.'] := by decide
      rw [low] at head
      have starts := (List.isPrefixOf_iff_prefix).mpr
        (List.prefix_append ['l', 'a', 't', 'e', 's', 't', '.'] (rest.map Char.toLower))
      rw [head] at starts
      exact absurd starts Bool.false_ne_true

theorem named_not_bracketed {t : Str} (h : isNamedVersion t = true) : isBracketed t = false := by
  cases t with
  | nil => rfl
  | cons c cs =>
    cases e : isBracketed (c :: cs) with
    | false => rfl
    | true =>
      simp only [isNamedVersion, isVersionToken, Bool.and_eq_true, List.all_cons] at h
      obtain ⟨⟨_, _, token, _⟩, _⟩ := h
      simp only [isBracketed, Bool.or_eq_true, beq_iff_eq] at e
      rcases e with (rfl | rfl) | rfl <;> exact absurd token (by decide)

theorem takeInterval_spec {s tail : Str} (h : takeInterval s = some tail) :
    ∃ o body c, s = o :: (body ++ c :: tail) ∧ c ∈ gradleClosers ∧ '$' ∉ o :: (body ++ [c]) := by
  cases s with
  | nil => simp [takeInterval] at h
  | cons o rest =>
    simp only [takeInterval] at h
    split at h
    · simp at h
    rename_i openerOk
    split at h
    case h_2 => simp at h
    rename_i c after split
    split at h
    · simp at h
    rename_i closerOk
    have closer : c ∈ gradleClosers := by
      simpa [gradleClosers, -not_or, Decidable.imp_iff_not_or, or_assoc] using closerOk
    have opener : o ≠ '$' := by
      rintro rfl
      exact openerOk (by decide)
    have closing : c ≠ '$' := by
      rintro rfl
      exact closerOk (by decide)
    simp only [Option.ite_none_right_eq_some, Option.some.injEq] at h
    obtain ⟨ok, rfl⟩ := h
    generalize hbody : rest.takeWhile (fun c => !isBracket c) = body at ok
    have shape : rest = body ++ c :: after := by
      rw [← hbody, ← split]
      exact List.takeWhile_append_dropWhile.symm
    have free : '$' ∉ body := by
      intro mem
      obtain ⟨piece, pieces, inside⟩ :=
        mem_splitOnP (p := (· == ',')) mem (by decide)
      have trimmed : '$' ∈ trim piece := mem_trim inside (by decide)
      have member : trim piece ∈ (splitOnP (· == ',') body).map trim :=
        List.mem_map_of_mem pieces
      have no : isNamedVersion (trim piece) = false := by
        cases e : isNamedVersion (trim piece) with
        | false => rfl
        | true => exact absurd trimmed (named_no_dollar e)
      have full : (trim piece).isEmpty = false := by
        cases e : trim piece with
        | nil => rw [e] at trimmed; simp at trimmed
        | cons _ _ => rfl
      revert ok member
      generalize (splitOnP (· == ',') body).map trim = parts
      intro ok member
      split at ok
      · rw [List.mem_singleton] at member
        rw [← member, no, Bool.and_false] at ok
        exact Bool.false_ne_true ok
      · simp only [Bool.and_eq_true, Bool.or_eq_true] at ok
        obtain ⟨⟨_, lower⟩, upper⟩ := ok
        rcases List.mem_cons.mp member with same | member
        · rw [← same, full, no] at lower
          exact lower.elim Bool.false_ne_true Bool.false_ne_true
        · rw [List.mem_singleton] at member
          rw [← member, full, no] at upper
          exact upper.elim Bool.false_ne_true Bool.false_ne_true
      · exact Bool.false_ne_true ok
    refine ⟨o, body, c, by rw [shape], closer, ?_⟩
    simp only [List.mem_cons, List.mem_append, List.not_mem_nil, or_false, not_or]
    exact ⟨Ne.symm opener, free, Ne.symm closing⟩

/-- What `intervalList` accepts holds no `$` and ends in a closer, up to whitespace. -/
theorem intervalList_spec {fuel : Nat} {s : Str} (h : intervalList fuel s = true) :
    '$' ∉ s ∧ ∃ front c after, s = front ++ c :: after ∧ c ∈ gradleClosers ∧
      ∀ x ∈ after, isSpace x = true := by
  induction fuel generalizing s with
  | zero => simp [intervalList] at h
  | succ fuel ih =>
    simp only [intervalList] at h
    split at h
    · simp at h
    rename_i tail taken
    obtain ⟨o, body, c, shape, closer, clean⟩ := takeInterval_spec taken
    have group : s = o :: (body ++ [c]) ++ tail := by simp [shape]
    split at h
    · rename_i done
      have spaces : ∀ x ∈ tail, isSpace x = true := all_of_dropWhile_nil done
      refine ⟨?_, o :: body, c, tail, shape, closer, spaces⟩
      rw [group, List.mem_append, not_or]
      exact ⟨clean, fun mem => absurd (spaces _ mem) (by decide)⟩
    · rename_i rest comma
      obtain ⟨none_, front, last, after, e, closing, spaces⟩ := ih h
      have tailShape : tail = tail.takeWhile isSpace ++ ',' :: rest := by
        rw [← comma]
        exact List.takeWhile_append_dropWhile.symm
      have restShape : rest = rest.takeWhile isSpace ++ trimStart rest :=
        List.takeWhile_append_dropWhile.symm
      refine ⟨?_, o :: (body ++ [c]) ++ tail.takeWhile isSpace ++ ',' :: rest.takeWhile isSpace ++
        front, last, after, ?_, closing, spaces⟩
      · have whole : '$' ∉ tail := by
          rw [tailShape, List.mem_append, List.mem_cons, not_or, not_or]
          refine ⟨fun mem => absurd (mem_takeWhile mem) (by decide), by decide, ?_⟩
          rw [restShape, List.mem_append, not_or]
          exact ⟨fun mem => absurd (mem_takeWhile mem) (by decide), none_⟩
        rw [group, List.mem_append, not_or]
        exact ⟨clean, whole⟩
      · have whole : tail = tail.takeWhile isSpace ++
            ',' :: (rest.takeWhile isSpace ++ (front ++ last :: after)) := by
          rw [← e, ← restShape]
          exact tailShape
        rw [group]
        conv => lhs; rw [whole]
        simp
    · simp at h

theorem part_no_dollar {t : Str} (h : isPart t = true) : '$' ∉ t := by
  simp only [isPart, Bool.or_eq_true] at h
  rcases h with (status | named) | intervals
  · obtain ⟨word, mem, same⟩ := List.any_eq_true.mp status
    rw [beq_iff_eq] at same
    subst same
    simp only [statuses, List.mem_cons, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | rfl | rfl <;> decide
  · exact named_no_dollar named
  · exact fun mem => (intervalList_spec intervals).1 (mem_trim mem (by decide))

theorem part_bracketed {t : Str} (h : isPart t = true) (bracketed : isBracketed t = true)
    (trimmed : trim t = t) : ∃ c ∈ gradleClosers, t.getLast? = some c := by
  simp only [isPart, Bool.or_eq_true] at h
  rcases h with (status | named) | intervals
  · obtain ⟨word, _, same⟩ := List.any_eq_true.mp status
    rw [beq_iff_eq] at same
    subst same
    exact absurd bracketed (by simp [isBracketed])
  · rw [named_not_bracketed named] at bracketed
    exact absurd bracketed Bool.false_ne_true
  · obtain ⟨_, front, c, after, shape, closer, spaces⟩ := intervalList_spec intervals
    rw [trimmed] at shape
    have empty : after = [] := by
      cases last : after.getLast? with
      | none => exact List.getLast?_eq_none_iff.mp last
      | some x =>
        have solid : isSpace x = false := by
          refine trim_last (s := t) ?_
          rw [trimmed, shape, List.getLast?_append, List.getLast?_cons, last]
          rfl
        rw [spaces x (List.mem_of_getLast? last)] at solid
        exact absurd solid.symm Bool.false_ne_true
    exact ⟨c, closer, by rw [shape, empty]; simp⟩

theorem recognised_no_dollar {r : Str} (h : recognised r = true) : '$' ∉ r := by
  intro mem
  have trimmed : '$' ∈ trim r := mem_trim mem (by decide)
  unfold recognised at h
  split at h
  · rename_i strictly preferred found
    simp only [Bool.and_eq_true, List.all_cons, List.all_nil, Bool.and_true, Bool.or_eq_true] at h
    obtain ⟨_, first, second⟩ := h
    have side : ∀ half : Str, '$' ∈ half →
        (trim half).isEmpty = true ∨ isPart (trim half) = true → False := by
      intro half inside good
      have kept : '$' ∈ trim half := mem_trim inside (by decide)
      rcases good with empty | part
      · rw [List.isEmpty_iff] at empty
        rw [empty] at kept
        simp at kept
      · exact part_no_dollar part kept
    rw [splitStrict_some found, List.mem_append, List.mem_cons, List.mem_cons] at trimmed
    rcases trimmed with inside | marker | marker | inside
    · exact side _ inside first
    · exact absurd marker (by decide)
    · exact absurd marker (by decide)
    · exact side _ inside second
  · exact part_no_dollar h trimmed

theorem bracket_not_space {s : Str} {c : Char} (h : isBracketed s = true)
    (head : s.head? = some c) : isSpace c = false := by
  cases s with
  | nil => simp at head
  | cons d ds =>
    cases head
    simp only [isBracketed, Bool.or_eq_true, beq_iff_eq] at h
    rcases h with (rfl | rfl) | rfl <;> decide

/-- A recognised bracketed `strictly` part ends in a closer unless it ends in whitespace. -/
theorem bracketed_ends_closed {r : Str} {d : Char} (accepted : recognised r = true)
    (bracketed : isBracketed (stripStrict r) = true)
    (last : (stripStrict r).getLast? = some d) (solid : isSpace d = false) :
    d ∈ gradleClosers := by
  have closed : isPart (stripStrict r) = true → d ∈ gradleClosers := by
    intro part
    have trimmed : trim (stripStrict r) = stripStrict r :=
      trim_eq_self (fun _ => bracket_not_space bracketed)
        (fun c hc => by rw [last] at hc; cases hc; exact solid)
    obtain ⟨c, closer, ends⟩ := part_bracketed part bracketed trimmed
    rw [last] at ends
    cases ends
    exact closer
  apply closed
  cases found : splitStrict (trimEnd r) with
  | none =>
    have same : stripStrict r = r := by unfold stripStrict; rw [found]
    rw [same] at bracketed last ⊢
    have whole : trim r = r :=
      trim_eq_self (fun _ => bracket_not_space bracketed)
        (fun c hc => by rw [last] at hc; cases hc; exact solid)
    have unmarked : trimEnd r = r :=
      trimEnd_eq_self fun c hc => by rw [last] at hc; cases hc; exact solid
    rw [unmarked] at found
    unfold recognised at accepted
    rw [whole, found] at accepted
    exact accepted
  | some pair =>
    obtain ⟨strictly, preferred⟩ := pair
    have same : stripStrict r = trimEnd strictly := by unfold stripStrict; rw [found]
    rw [same] at bracketed ⊢
    cases shape : trimEnd strictly with
    | nil => rw [shape] at bracketed; simp [isBracketed] at bracketed
    | cons c cs =>
      rw [shape] at bracketed
      have nonspace : isSpace c = false := bracket_not_space bracketed rfl
      obtain ⟨more, strictShape⟩ : c :: cs <+: strictly := shape ▸ trimEnd_prefix strictly
      have inner : strictly <+: trimEnd r :=
        splitStrict_some found ▸ List.prefix_append _ _
      obtain ⟨rest, whole⟩ := inner.trans (trimEnd_prefix r)
      have head : trimStart r = r := by
        rw [← whole, ← strictShape]
        simp [trimStart, nonspace]
      have halfHead : trimStart strictly = strictly := by
        rw [← strictShape]
        simp [trimStart, nonspace]
      have trimmed : trim r = trimEnd r := by
        show trimEnd (trimStart r) = trimEnd r
        rw [head]
      have half : trim strictly = c :: cs := by
        show trimEnd (trimStart strictly) = c :: cs
        rw [halfHead, shape]
      unfold recognised at accepted
      rw [trimmed, found] at accepted
      simp only [Bool.and_eq_true, List.all_cons, List.all_nil, Bool.and_true,
        Bool.or_eq_true] at accepted
      obtain ⟨_, first, _⟩ := accepted
      rw [half] at first
      exact first.resolve_left (by simp)

end Recognised

section Intervals

theorem standardBrackets_group {o c : Char} (inner : Str) (ho : isSpace o = false)
    (hc : isSpace c = false) :
    standardBrackets (o :: (inner ++ [c])) =
      (if o = ']' then '(' else o) :: (inner ++ [if c = '[' then ')' else c]) := by
  have trimmed : trim (o :: (inner ++ [c])) = o :: (inner ++ [c]) := by
    have := trim_around (before := []) (after := []) (body := inner) (by simp) (by simp) ho hc
    simpa using this
  unfold standardBrackets
  rw [trimmed]
  by_cases h : o = ']' <;> by_cases h' : c = '[' <;> simp [h, h']

theorem opener_solid {o : Char} (h : o ∈ gradleOpeners) :
    isSpace o = false ∧ isSpace (if o = ']' then '(' else o) = false ∧ o ≠ '!' ∧ o ≠ '$' ∧
      o ≠ 'l' ∧ (o == '[' || o == '(' || o == ']') = true := by
  simp only [gradleOpeners, List.mem_cons, List.not_mem_nil, or_false] at h
  rcases h with rfl | rfl | rfl <;> decide

theorem closer_solid {c : Char} (h : c ∈ gradleClosers) :
    isSpace c = false ∧ isSpace (if c = '[' then ')' else c) = false ∧ c ≠ '!' ∧ c ≠ '$' ∧
      c ≠ 'T' ∧ c ≠ '+' ∧ isBracket c = true := by
  simp only [gradleClosers, List.mem_cons, List.not_mem_nil, or_false] at h
  rcases h with rfl | rfl | rfl <;> decide

/-- Text in brackets without `!` and `$` is evaluated as an interval. -/
theorem group_evaluated {o c : Char} {inner : Str} (ho : o ∈ gradleOpeners)
    (hc : c ∈ gradleClosers) (bang : '!' ∉ inner) (dollar : '$' ∉ inner) (v : Str) :
    satisfies v (o :: (inner ++ [c])) = rangeSatisfies v (o :: (inner ++ [c])) ∧
      compiledMatches v (o :: (inner ++ [c])) =
        (parseRange (o :: (inner ++ [c]))).map (rangeContains Maven.compareForRange v) := by
  obtain ⟨_, _, oBang, oDollar, oLatest, opens⟩ := opener_solid ho
  obtain ⟨_, _, cBang, cDollar, cSnapshot, cPlus, _⟩ := closer_solid hc
  have last : (o :: (inner ++ [c])).getLast? = some c := by
    rw [← List.cons_append, List.getLast?_append]
    rfl
  have unresolved : isUnresolved (o :: (inner ++ [c])) = false := by
    simp [isUnresolved, Ne.symm oDollar, dollar, Ne.symm cDollar]
  have strip : stripStrict (o :: (inner ++ [c])) = o :: (inner ++ [c]) :=
    stripStrict_plain (by simp [Ne.symm oBang, bang, Ne.symm cBang])
  have latest : isLatest (o :: (inner ++ [c])) = false := by
    simp [isLatest, List.isPrefixOf, oLatest, Ne.symm oLatest]
  have snapshot := not_snapshot last cSnapshot
  have plus : stripLast '+' (o :: (inner ++ [c])) = none :=
    stripLast_none (by rw [last]; simpa using cPlus)
  have bracketed : isBracketed (o :: (inner ++ [c])) = true := by
    simpa [isBracketed] using opens
  refine ⟨?_, ?_⟩
  · simp [satisfies, unresolved, strip, latest, snapshot, plus, bracketed]
  · cases parsed : parseRange (o :: (inner ++ [c])) with
    | none => simp [compiledMatches, compile, strip, bracketed, parsed]
    | some range =>
      simp [compiledMatches, compile, strip, unresolved, latest, snapshot, plus, bracketed,
        parsed, Compiled.admits]

theorem parseInterval_nested {o c : Char} {inner : Str} (ho : isSpace o = false)
    (hc : isSpace c = false) (nested : inner.any isBracket = true) :
    parseInterval Maven.compareForRange (o :: (inner ++ [c])) = none := by
  have trimmed : trim (o :: (inner ++ [c])) = o :: (inner ++ [c]) := by
    have := trim_around (before := []) (after := []) (body := inner) (by simp) (by simp) ho hc
    simpa using this
  unfold parseInterval
  rw [trimmed]
  simp only [List.reverse_append, List.reverse_singleton, List.singleton_append,
    List.reverse_reverse, nested, ite_true, ite_self]

theorem group_range {o c : Char} {inner : Str} {range : Range} (ho : o ∈ gradleOpeners)
    (hc : c ∈ gradleClosers) (bang : '!' ∉ inner) (dollar : '$' ∉ inner)
    (parsed : parseInterval Maven.compareForRange
      ((if o = ']' then '(' else o) :: (inner ++ [if c = '[' then ')' else c])) = some range)
    (v : Str) :
    satisfies v (o :: (inner ++ [c])) = true ↔ InRange Maven.compareForRange v range := by
  have read : parseRange (o :: (inner ++ [c])) = some range := by
    rw [parseRange, standardBrackets_group inner (opener_solid ho).1 (closer_solid hc).1]
    exact parsed
  rw [(group_evaluated ho hc bang dollar v).1]
  simp only [rangeSatisfies, read, rangeContains_iff]

end Intervals

end GradleAux

open GradleAux

theorem gradleNumericOrder : Spec.gradleNumericOrder := by
  intro a b
  refine ⟨?_, fun x y hx hy => ?_⟩
  · rintro (h | h)
    · simp [tryCompare, h]
    · cases e : numericSegments a <;> simp [tryCompare, e, h]
  have same : tryCompare a b = cmpSegments x y := by simp [tryCompare, hx, hy]
  rw [same]
  exact ⟨segments_eq_iff x y, segments_lt_iff x y, segments_gt_iff x y, segments_none_iff x y⟩

theorem gradleStrictPartialOrder : Spec.gradleStrictPartialOrder := by
  intro a b c
  refine ⟨fun parsed => ?_, ?_, fun equal => ?_, fun first second => ?_⟩
  · obtain ⟨x, hx⟩ := Option.isSome_iff_exists.mp parsed
    simp [tryCompare, hx, (segments_eq_iff x x).mpr rfl]
  · unfold tryCompare
    cases numericSegments a <;> cases numericSegments b <;> simp
    exact segments_swap _ _
  · cases ha : numericSegments a with
    | none => simp [tryCompare, ha] at equal
    | some x =>
      cases hb : numericSegments b with
      | none => simp [tryCompare, ha, hb] at equal
      | some y =>
        have same : x = y := (segments_eq_iff x y).mp (by simpa [tryCompare, ha, hb] using equal)
        simp [tryCompare, ha, hb, same]
  · cases ha : numericSegments a with
    | none => simp [tryCompare, ha] at first
    | some x =>
      cases hb : numericSegments b with
      | none => simp [tryCompare, ha, hb] at first
      | some y =>
        cases hc : numericSegments c with
        | none => simp [tryCompare, hb, hc] at second
        | some z =>
          simp only [tryCompare, ha, hb, hc, Option.bind_some] at first second ⊢
          exact segments_lt_trans x y z first second

theorem gradleDenotation : Spec.gradleDenotation := by
  intro r accepted s
  have dollar : '$' ∉ r := recognised_no_dollar accepted.1
  have dollarS : '$' ∉ s := fun mem => dollar (stripStrict_subset r _ mem)
  have closed : isBracketed s = true → ∀ d, s.getLast? = some d → isSpace d = false →
      d ∈ gradleClosers :=
    fun bracketed _ last solid => bracketed_ends_closed accepted.1 bracketed last solid
  have unresolved : s ≠ [] → isUnresolved s = false ∧ isUnresolved r = false := by
    intro ne
    have full : r ≠ [] := by
      intro empty
      refine ne ?_
      show stripStrict r = []
      rw [empty]
      rfl
    exact ⟨by simp [isUnresolved, ne, dollarS], by simp [isUnresolved, full, dollar]⟩
  refine ⟨fun admits v => ?_, fun rejects => ?_⟩
  · have flag : (isUnresolved s || isLatest s || Maven.isSnapshot s) = true := by
      rcases admits with empty | word | dotted | pin
      · simp [isUnresolved, empty]
      · simp [isLatest, word]
      · have starts := (List.isPrefixOf_iff_prefix).mpr dotted
        simp [isLatest, starts]
      · have ends := (List.isSuffixOf_iff_suffix).mpr pin
        simp [Maven.isSnapshot, ends]
    have readable : (isBracketed s && (parseRange s).isNone) = false := by
      cases bracketed : isBracketed s with
      | false => rfl
      | true =>
        exfalso
        rcases admits with empty | word | dotted | pin
        · rw [empty] at bracketed
          simp [isBracketed] at bracketed
        · rw [word] at bracketed
          simp [isBracketed] at bracketed
        · obtain ⟨rest, shape⟩ := dotted
          rw [← shape] at bracketed
          simp [isBracketed] at bracketed
        · obtain ⟨front, shape⟩ := pin
          have last : s.getLast? = some 'T' := by
            rw [← shape, List.getLast?_append]
            rfl
          exact absurd (closed bracketed _ last (by decide)) (by decide)
    have compiled : compile r = some .always := by
      show (if isBracketed s && (parseRange s).isNone then none
        else if isUnresolved s || isLatest s || Maven.isSnapshot s then some Compiled.always
        else _) = some .always
      rw [readable, flag]
      rfl
    refine ⟨?_, by simp [compiledMatches, compiled, Compiled.admits]⟩
    show (if isUnresolved r then true
      else if isUnresolved s || isLatest s || Maven.isSnapshot s then true else _) = true
    rw [flag]
    simp
  · have ne : s ≠ [] := fun empty => rejects (.inl empty)
    obtain ⟨unS, unR⟩ := unresolved ne
    have latest : isLatest s = false := by
      cases e : isLatest s with
      | false => rfl
      | true =>
        simp only [isLatest, Bool.or_eq_true, beq_iff_eq, List.isPrefixOf_iff_prefix] at e
        exact absurd (e.elim (fun w => .inr (.inl w)) (fun d => .inr (.inr (.inl d)))) rejects
    have snapshot : Maven.isSnapshot s = false := by
      cases e : Maven.isSnapshot s with
      | false => rfl
      | true =>
        rw [Maven.isSnapshot, List.isSuffixOf_iff_suffix] at e
        exact absurd (.inr (.inr (.inr e))) rejects
    have flag : (isUnresolved s || isLatest s || Maven.isSnapshot s) = false := by
      rw [unS, latest, snapshot]
      rfl
    have sat : ∀ v, satisfies v r =
        match stripLast '+' s with
        | some prefix_ => prefixAdmits v prefix_
        | none => if isBracketed s then rangeSatisfies v s else v == s := by
      intro v
      show (if isUnresolved r then true
        else if isUnresolved s || isLatest s || Maven.isSnapshot s then true else _) = _
      rw [unR, flag]
      rfl
    have comp : compile r =
        if isBracketed s && (parseRange s).isNone then none
        else match stripLast '+' s with
          | some prefix_ => some (.dynamic prefix_)
          | none =>
            match if isBracketed s then parseRange s else none with
            | some range => some (.range range)
            | none => some (.exact s) := by
      show (if isBracketed s && (parseRange s).isNone then none
        else if isUnresolved s || isLatest s || Maven.isSnapshot s then some Compiled.always
        else _) = _
      rw [flag]
      rfl
    refine ⟨fun p shape v => ?_, fun noPlus bracketed => ?_, fun noPlus plain v => ?_⟩
    · have plus : stripLast '+' s = some p := by rw [shape, stripLast_some]
      have plain : isBracketed s = false := by
        cases bracketed : isBracketed s with
        | false => rfl
        | true =>
          have last : s.getLast? = some '+' := by
            rw [shape, List.getLast?_append]
            rfl
          exact absurd (closed bracketed _ last (by decide)) (by decide)
      have answer : satisfies v r = prefixAdmits v p := by rw [sat, plus]
      refine ⟨?_, ?_⟩
      · rw [answer]
        simp [prefixAdmits, withoutTrailingDots]
      · rw [answer]
        simp [compiledMatches, comp, plain, plus, Compiled.admits]
    · have plus : stripLast '+' s = none := stripLast_none noPlus
      refine ⟨fun range parsed v => ?_, fun parsed v => ?_⟩
      · have answer : satisfies v r = rangeContains Maven.compareForRange v range := by
          rw [sat, plus]
          simp only [bracketed, ite_true, rangeSatisfies, parsed]
        refine ⟨by rw [answer, rangeContains_iff], ?_⟩
        rw [answer]
        simp [compiledMatches, comp, bracketed, parsed, plus, Compiled.admits]
      · refine ⟨?_, by simp [compiledMatches, comp, bracketed, parsed]⟩
        rw [sat, plus]
        simp only [bracketed, ite_true, rangeSatisfies, parsed]
    · have plus : stripLast '+' s = none := stripLast_none noPlus
      have answer : satisfies v r = (v == s) := by
        rw [sat, plus]
        simp only [plain, Bool.false_eq_true, ite_false]
      refine ⟨by rw [answer, beq_iff_eq], ?_⟩
      rw [answer]
      simp [compiledMatches, comp, plain, plus, Compiled.admits]

theorem gradleStrictIgnoresPreferred : Spec.gradleStrictIgnoresPreferred := by
  intro v strictly preferred bang dollar dollar' last r
  have kept : trimEnd strictly = strictly := trimEnd_eq_self last
  have marked : trimEnd r = strictly ++ '!' :: '!' :: trimEnd preferred := by
    have inner := trimEnd_around [] preferred (c := '!') (by decide)
    rw [List.nil_append, List.nil_append] at inner
    show trimEnd (strictly ++ '!' :: '!' :: preferred) = _
    rw [trimEnd_around strictly ('!' :: preferred) (by decide), inner]
  have stripped : stripStrict r = strictly := by
    unfold stripStrict
    rw [marked, splitStrict_first bang]
    exact kept
  have alone : stripStrict strictly = strictly := stripStrict_plain bang
  have unresolved : isUnresolved r = false := by
    simp [r, isUnresolved, dollar, dollar']
  refine ⟨?_, by simp only [compiledMatches, compile, stripped, alone]⟩
  cases empty : strictly.isEmpty with
  | true =>
    have short : isUnresolved strictly = true := by simp [isUnresolved, empty]
    simp [satisfies, unresolved, stripped, short]
  | false =>
    have full : isUnresolved strictly = false := by simp [isUnresolved, empty, dollar]
    simp only [satisfies, unresolved, full, stripped, alone, Bool.false_eq_true, ite_false]

theorem gradleUnionSatisfiesNothing : Spec.gradleUnionSatisfiesNothing := by
  intro o c o' c' body body' v ho hc ho' hc' free r
  have shape : r = o :: ((body ++ c :: ',' :: o' :: body') ++ [c']) := by simp [r]
  have clean : ∀ x : Char, (x = '!' ∨ x = '$') → x ∉ body ++ c :: ',' :: o' :: body' := by
    intro x special mem
    have inBody : x ∉ body ++ body' := by
      intro inside
      exact special.elim (fun e => (free x inside).1 e) (fun e => (free x inside).2 e)
    rw [List.mem_append, not_or] at inBody
    simp only [List.mem_append, List.mem_cons] at mem
    rcases mem with mem | rfl | rfl | rfl | mem
    · exact inBody.1 mem
    · exact special.elim (closer_solid hc).2.2.1 (closer_solid hc).2.2.2.1
    · exact special.elim (by decide) (by decide)
    · exact special.elim (opener_solid ho').2.2.1 (opener_solid ho').2.2.2.1
    · exact inBody.2 mem
  have nested : (body ++ c :: ',' :: o' :: body').any isBracket = true :=
    List.any_eq_true.mpr ⟨c, by simp, (closer_solid hc).2.2.2.2.2.2⟩
  have unread : parseRange r = none := by
    rw [shape, parseRange, standardBrackets_group _ (opener_solid ho).1 (closer_solid hc').1]
    exact parseInterval_nested (opener_solid ho).2.1 (closer_solid hc').2.1 nested
  have evaluated := group_evaluated ho hc' (clean '!' (.inl rfl)) (clean '$' (.inr rfl)) v
  rw [← shape] at evaluated
  refine ⟨?_, ?_⟩
  · rw [evaluated.1]
    simp only [rangeSatisfies, unread]
  · rw [evaluated.2, unread]
    rfl

theorem gradleDocumentedForms : Spec.gradleDocumentedForms := by
  intro v a b ha hb
  have special : ∀ x : Char, plainChar x = false → x ∉ a :=
    fun x hx mem => plain_not_mem ha hx x mem rfl
  have between : ∀ x : Char, plainChar x = false → x ≠ ',' → x ∉ a ++ ',' :: b := by
    intro x hx comma mem
    rcases List.mem_append.mp mem with mem | mem
    · exact special x hx mem
    · rcases List.mem_cons.mp mem with rfl | mem
      · exact comma rfl
      · exact plain_not_mem hb hx x mem rfl
  have bang := between '!' (by decide) (by decide)
  have dollar := between '$' (by decide) (by decide)
  have interval : ∀ (o c : Char), o ∈ gradleOpeners → c ∈ gradleClosers →
      ∀ (i j : Bool), Maven.compareForRange a b = .lt →
        (if o = ']' then '(' else o) = (if i then '[' else '(') →
        (if c = '[' then ')' else c) = (if j then ']' else ')') →
        ∀ w, satisfies w (o :: ((a ++ ',' :: b) ++ [c])) = true ↔
          NotBelow Maven.compareForRange i w a ∧ NotAbove Maven.compareForRange j w b := by
    intro o c ho hc i j lt opened closing w
    have parsed := parseInterval_between Maven.compareForRange ha hb lt i j
    rw [betweenText_shape, ← opened, ← closing] at parsed
    rw [group_range ho hc bang dollar parsed w]
    cases i <;> cases j <;> simp [InRange, AboveEdge, BelowEdge, NotBelow, NotAbove]
  have bound : ¬NotAbove Maven.compareForRange false b b := by
    simp [NotAbove, mavenRangeSymmetric.1 b]
  refine ⟨fun lt _ => ?_, fun lt _ => ?_, fun lt _ => ?_, fun noDot accepted other => ?_,
    fun noPin noLatest accepted => ?_⟩
  · rw [betweenText_shape]
    exact interval '[' ']' (by decide) (by decide) true true lt (by decide) (by decide) v
  · rw [betweenText_shape]
    have reads := interval '[' ')' (by decide) (by decide) true false lt (by decide) (by decide)
    refine ⟨?_, fun _ => reads v⟩
    exact Bool.eq_false_iff.mpr fun h => bound ((reads b).mp h).2
  · have shape : reversedText a b = ']' :: ((a ++ ',' :: b) ++ ['[']) := by
      simp [reversedText]
    rw [shape]
    have reads := interval ']' '[' (by decide) (by decide) false false lt (by decide) (by decide)
    refine ⟨?_, fun _ => reads v⟩
    exact Bool.eq_false_iff.mpr fun h => bound ((reads b).mp h).2
  · have ne : a ≠ [] := (plain_mem ha).1
    have shape : dynamicText a = (a ++ ['.']) ++ ['+'] := by simp [dynamicText]
    have last : (dynamicText a).getLast? = some '+' := by
      rw [shape, List.getLast?_append]
      rfl
    have solid : trim (dynamicText a) = dynamicText a := by
      refine trim_of_no_space fun x hx => ?_
      rcases List.mem_append.mp hx with hx | hx
      · exact plainChar_not_space ((plain_mem ha).2 x hx)
      · simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
        rcases hx with rfl | rfl <;> decide
    have noBang : '!' ∉ dynamicText a := by
      simp [dynamicText, special '!' (by decide)]
    have noDollar : '$' ∉ dynamicText a := by
      simp [dynamicText, special '$' (by decide)]
    have part : isPart (dynamicText a) = true := by
      have h := accepted.1
      unfold recognised at h
      rw [solid, splitStrict_none noBang] at h
      exact h
    have named : isNamedVersion (dynamicText a) = true := by
      simp only [isPart, Bool.or_eq_true] at part
      rcases part with (status | named) | intervals
      · obtain ⟨word, mem, same⟩ := List.any_eq_true.mp status
        rw [beq_iff_eq] at same
        rw [same] at last
        simp only [statuses, List.mem_cons, List.not_mem_nil, or_false] at mem
        rcases mem with rfl | rfl | rfl <;> exact absurd last (by decide)
      · exact named
      · obtain ⟨_, front, c, after, e, closer, spaces⟩ := intervalList_spec intervals
        rw [solid] at e
        cases tail : after.getLast? with
        | none =>
          rw [List.getLast?_eq_none_iff.mp tail] at e
          rw [e, List.getLast?_append] at last
          exact absurd (Option.some.inj last) (closer_solid closer).2.2.2.2.2.1
        | some x =>
          have same : x = '+' := by
            rw [e, List.getLast?_append, List.getLast?_cons, tail] at last
            exact Option.some.inj last
          have space := spaces x (List.mem_of_getLast? tail)
          rw [same] at space
          exact absurd space (by decide)
    have unresolved : isUnresolved (dynamicText a) = false := by
      simp [isUnresolved, dynamicText, special '$' (by decide)]
    have latest := named_not_latest named
    have snapshot := not_snapshot last (by decide)
    have plus : stripLast '+' (dynamicText a) = some (a ++ ['.']) := by
      rw [shape, stripLast_some]
    have trimmedDots : ((a ++ ['.']).reverse.dropWhile (· == '.')).reverse = a := by
      cases e : a.reverse with
      | nil => exact absurd (List.reverse_eq_nil_iff.mp e) ne
      | cons d rest =>
        have end_ : a.getLast? = some d := by rw [← List.head?_reverse, e]; rfl
        have dot : (d == '.') = false := beq_false_of_ne fun same => noDot (same ▸ end_)
        have back : a = rest.reverse ++ [d] := by
          rw [← List.reverse_cons, ← e, List.reverse_reverse]
        simp [e, dot, ← back]
    have differs : (v == a) = false := beq_false_of_ne other
    have answer : satisfies v (dynamicText a) = (a ++ ['.']).isPrefixOf v := by
      simp only [satisfies, stripStrict_plain noBang, unresolved, latest, snapshot, plus,
        Bool.or_self, Bool.false_eq_true, ite_false, prefixAdmits, trimmedDots, differs,
        Bool.false_or]
    rw [answer, List.isPrefixOf_iff_prefix]
  · have ne : a ≠ [] := (plain_mem ha).1
    have noBang := special '!' (by decide)
    have noDollar := special '$' (by decide)
    have solid : ∀ x ∈ a, isSpace x = false :=
      fun x hx => plainChar_not_space ((plain_mem ha).2 x hx)
    have same := (gradleStrictIgnoresPreferred v a [] noBang noDollar (by simp)
      (fun c hc => solid c (List.mem_of_getLast? hc))).1
    have part : isPart a = true := by
      have h := accepted.1
      have whole : trim (strictText a) = strictText a := by
        refine trim_of_no_space fun x hx => ?_
        rcases List.mem_append.mp hx with hx | hx
        · exact solid x hx
        · simp only [List.mem_cons, List.not_mem_nil, or_false, or_self] at hx
          subst hx
          decide
      have split : splitStrict (strictText a) = some (a, []) := splitStrict_first noBang []
      unfold recognised at h
      rw [whole, split] at h
      have empty : trim ([] : Str) = [] := rfl
      simp only [plain_trim ha, empty, Bool.and_eq_true, List.all_cons, List.all_nil,
        Bool.and_true, Bool.or_eq_true] at h
      exact h.2.1.resolve_left (by simpa using ne)
    have unresolved : isUnresolved a = false := by simp [isUnresolved, ne, noDollar]
    have latest : isLatest a = false := by
      cases e : isLatest a with
      | false => rfl
      | true =>
        simp only [isLatest, Bool.or_eq_true, beq_iff_eq, List.isPrefixOf_iff_prefix] at e
        rcases e with word | dotted
        · rw [word] at part
          exact absurd part (by decide)
        · exact absurd dotted noLatest
    have snapshot : Maven.isSnapshot a = false := by
      cases e : Maven.isSnapshot a with
      | false => rfl
      | true =>
        rw [Maven.isSnapshot, List.isSuffixOf_iff_suffix] at e
        exact absurd e noPin
    have plus : stripLast '+' a = none :=
      stripLast_none fun h => special '+' (by decide) (List.mem_of_getLast? h)
    have plain : isBracketed a = false := by
      cases e : a with
      | nil => rfl
      | cons c cs =>
        have free := plain_no_bracket ha c (by rw [e]; exact List.mem_cons_self ..)
        simp only [isBracket, Bool.or_eq_false_iff] at free
        simp [isBracketed, free.1.1.1, free.1.1.2, free.1.2]
    have answer : satisfies v a = (v == a) := by
      simp only [satisfies, stripStrict_plain noBang, unresolved, latest, snapshot, plus, plain,
        Bool.or_self, Bool.false_eq_true, ite_false]
    have marked : satisfies v (strictText a) = satisfies v a := same
    rw [marked, answer, beq_iff_eq]

end Deps.Proofs
