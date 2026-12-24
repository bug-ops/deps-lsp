import Deps.Spec.Order

/-!
# Lemmas shared by the proofs

Total preorders are closed under pullback, `Ordering.then`, lexicographic and padded comparison;
and `trim` facts about the model's strings.
-/

namespace Deps.Proofs

open Deps.Model Deps.Spec

section Preorder

variable {α β : Type} {cmp : α → α → Ordering}

theorem eq_symm (T : IsTotalPreorder cmp) {a b : α} (h : cmp a b = .eq) : cmp b a = .eq := by
  rw [T.swap b a, h]; rfl

theorem gt_iff_lt (T : IsTotalPreorder cmp) (a b : α) : cmp a b = .gt ↔ cmp b a = .lt := by
  rw [T.swap a b]; cases cmp b a <;> simp [Ordering.swap]

theorem le_iff_ge (T : IsTotalPreorder cmp) (a b : α) : cmp a b ≠ .gt ↔ cmp b a ≠ .lt :=
  not_congr (gt_iff_lt T a b)

theorem lt_of_lt_of_le (T : IsTotalPreorder cmp) {a b c : α} (h₁ : cmp a b = .lt)
    (h₂ : cmp b c ≠ .gt) : cmp a c = .lt := by
  have hba : cmp b a = .gt := (gt_iff_lt T b a).mpr h₁
  cases h : cmp a c with
  | lt => rfl
  | eq => exact absurd hba (T.trans b c a h₂ (by rw [eq_symm T h]; decide))
  | gt =>
    have hca : cmp c a = .lt := (gt_iff_lt T a c).mp h
    exact absurd hba (T.trans b c a h₂ (by rw [hca]; decide))

theorem lt_of_le_of_lt (T : IsTotalPreorder cmp) {a b c : α} (h₁ : cmp a b ≠ .gt)
    (h₂ : cmp b c = .lt) : cmp a c = .lt := by
  have hcb : cmp c b = .gt := (gt_iff_lt T c b).mpr h₂
  cases h : cmp a c with
  | lt => rfl
  | eq => exact absurd hcb (T.trans c a b (by rw [eq_symm T h]; decide) h₁)
  | gt =>
    have hca : cmp c a = .lt := (gt_iff_lt T a c).mp h
    exact absurd hcb (T.trans c a b (by rw [hca]; decide) h₁)

theorem eq_trans' (T : IsTotalPreorder cmp) {a b c : α} (h₁ : cmp a b = .eq)
    (h₂ : cmp b c = .eq) : cmp a c = .eq := by
  have hac : cmp a c ≠ .gt := T.trans a b c (by rw [h₁]; decide) (by rw [h₂]; decide)
  have hca : cmp c a ≠ .gt :=
    T.trans c b a (by rw [eq_symm T h₂]; decide) (by rw [eq_symm T h₁]; decide)
  have hac' : cmp a c ≠ .lt := (le_iff_ge T c a).mp hca
  cases h : cmp a c <;> simp_all

/-- Pullback along any function. -/
theorem total_comap {cmp : β → β → Ordering} (T : IsTotalPreorder cmp) (f : α → β) :
    IsTotalPreorder fun a b => cmp (f a) (f b) :=
  ⟨fun a => T.refl (f a), fun a b => T.swap (f a) (f b),
    fun a b c => T.trans (f a) (f b) (f c)⟩

/-- The key step of every lexicographic transitivity proof. -/
theorem then_trans (T : IsTotalPreorder cmp) {a b c : α} {x y z : Ordering}
    (h₁ : (cmp a b).then x ≠ .gt) (h₂ : (cmp b c).then y ≠ .gt)
    (tail : x ≠ .gt → y ≠ .gt → z ≠ .gt) : (cmp a c).then z ≠ .gt := by
  cases hab : cmp a b with
  | gt => simp [hab, Ordering.then] at h₁
  | lt =>
    have hbc : cmp b c ≠ .gt := by intro h; simp [h, Ordering.then] at h₂
    simp [lt_of_lt_of_le T hab hbc, Ordering.then]
  | eq =>
    cases hbc : cmp b c with
    | gt => simp [hbc, Ordering.then] at h₂
    | lt => simp [lt_of_le_of_lt T (by rw [hab]; decide) hbc, Ordering.then]
    | eq =>
      simp only [eq_trans' T hab hbc, Ordering.then]
      simp only [hab, Ordering.then] at h₁
      simp only [hbc, Ordering.then] at h₂
      exact tail h₁ h₂

theorem total_then {p q : α → α → Ordering} (P : IsTotalPreorder p) (Q : IsTotalPreorder q) :
    IsTotalPreorder fun a b => (p a b).then (q a b) := by
  refine ⟨fun a => ?_, fun a b => ?_, fun a b c h₁ h₂ => ?_⟩
  · simp [P.refl, Q.refl, Ordering.then]
  · rw [P.swap a b, Q.swap a b, Ordering.swap_then]
  · exact then_trans P h₁ h₂ (Q.trans a b c)

theorem total_lex (T : IsTotalPreorder cmp) : IsTotalPreorder (lexCmp cmp) := by
  refine ⟨fun a => ?_, fun a => ?_, fun a => ?_⟩
  · induction a with
    | nil => rfl
    | cons x xs ih => simp [lexCmp, T.refl, ih, Ordering.then]
  · induction a with
    | nil => intro b; cases b <;> rfl
    | cons x xs ih =>
      intro b
      cases b with
      | nil => rfl
      | cons y ys =>
        simp only [lexCmp]
        rw [Ordering.swap_then, ← T.swap, ← ih]
  · induction a with
    | nil => intro b c _ _; cases c <;> simp [lexCmp]
    | cons x xs ih =>
      intro b c h₁ h₂
      cases b with
      | nil => simp [lexCmp] at h₁
      | cons y ys =>
        cases c with
        | nil => simp [lexCmp] at h₂
        | cons z zs => exact then_trans T h₁ h₂ (ih ys zs)

/-- A list extended with the padding up to length `n`. -/
def pad (d : α) (n : Nat) (l : List α) : List α :=
  l ++ List.replicate (n - l.length) d

theorem pad_nil_succ (d : α) (n : Nat) : pad d (n + 1) [] = d :: pad d n [] := by
  simp [pad, List.replicate_succ]

theorem pad_cons_succ (d x : α) (n : Nat) (l : List α) :
    pad d (n + 1) (x :: l) = x :: pad d n l := by
  simp [pad]

theorem padCmp_nil_left (d : α) (b : List α) : padCmp cmp d [] b = padLeft cmp d b := by
  simp [padCmp]

theorem padCmp_nil_right (d : α) (a : List α) : padCmp cmp d a [] = padRight cmp d a := by
  cases a <;> simp [padCmp, padLeft, padRight]

theorem padCmp_eq_lex (T : IsTotalPreorder cmp) (d : α) (n : Nat) :
    ∀ a b : List α, a.length ≤ n → b.length ≤ n →
      padCmp cmp d a b = lexCmp cmp (pad d n a) (pad d n b) := by
  induction n with
  | zero =>
    intro a b ha hb
    cases a <;> cases b <;> simp_all [pad, padCmp, padLeft, lexCmp]
  | succ n ih =>
    intro a b ha hb
    cases a with
    | nil =>
      cases b with
      | nil => rw [(total_lex T).refl]; simp [padCmp, padLeft]
      | cons y ys =>
        have h := ih [] ys (Nat.zero_le n) (by simpa using hb)
        rw [padCmp_nil_left] at h
        simp only [pad_nil_succ, pad_cons_succ, lexCmp, padCmp, padLeft, h]
    | cons x xs =>
      cases b with
      | nil =>
        have h := ih xs [] (by simpa using ha) (Nat.zero_le n)
        rw [padCmp_nil_right] at h
        simp only [pad_nil_succ, pad_cons_succ, lexCmp, padCmp, h]
      | cons y ys =>
        have h := ih xs ys (by simpa using ha) (by simpa using hb)
        simp only [pad_cons_succ, lexCmp, padCmp, h]

theorem total_pad (T : IsTotalPreorder cmp) (d : α) : IsTotalPreorder (padCmp cmp d) := by
  have L := total_lex T
  refine ⟨fun a => ?_, fun a b => ?_, fun a b c h₁ h₂ => ?_⟩
  · rw [padCmp_eq_lex T d a.length a a (Nat.le_refl _) (Nat.le_refl _)]
    exact L.refl _
  · have ha : a.length ≤ max a.length b.length := Nat.le_max_left ..
    have hb : b.length ≤ max a.length b.length := Nat.le_max_right ..
    rw [padCmp_eq_lex T d _ a b ha hb, padCmp_eq_lex T d _ b a hb ha]
    exact L.swap _ _
  · have ha : a.length ≤ max a.length (max b.length c.length) := by omega
    have hb : b.length ≤ max a.length (max b.length c.length) := by omega
    have hc : c.length ≤ max a.length (max b.length c.length) := by omega
    rw [padCmp_eq_lex T d _ a b ha hb] at h₁
    rw [padCmp_eq_lex T d _ b c hb hc] at h₂
    rw [padCmp_eq_lex T d _ a c ha hc]
    exact L.trans _ _ _ h₁ h₂

end Preorder

theorem total_nat : IsTotalPreorder fun a b : Nat => compare a b :=
  ⟨fun _ => Nat.compare_eq_eq.mpr rfl, fun a b => (Nat.compare_swap b a).symm,
    fun _ _ _ h₁ h₂ => Nat.compare_ne_gt.mpr
      (Nat.le_trans (Nat.compare_ne_gt.mp h₁) (Nat.compare_ne_gt.mp h₂))⟩

theorem total_str : IsTotalPreorder cmpStr :=
  total_lex (total_comap total_nat Char.toNat)

/-- Two ordered classes: everything on the left is below everything on the right. -/
def sumCmp {α β : Type} (p : α → α → Ordering) (q : β → β → Ordering) :
    α ⊕ β → α ⊕ β → Ordering
  | .inl a, .inl b => p a b
  | .inr a, .inr b => q a b
  | .inl _, .inr _ => .lt
  | .inr _, .inl _ => .gt

theorem total_sum {α β : Type} {p : α → α → Ordering} {q : β → β → Ordering}
    (P : IsTotalPreorder p) (Q : IsTotalPreorder q) : IsTotalPreorder (sumCmp p q) := by
  refine ⟨fun a => ?_, fun a b => ?_, fun a b c => ?_⟩
  · cases a with
    | inl x => exact P.refl x
    | inr x => exact Q.refl x
  · cases a with
    | inl x =>
      cases b with
      | inl y => exact P.swap x y
      | inr y => rfl
    | inr x =>
      cases b with
      | inl y => rfl
      | inr y => exact Q.swap x y
  · cases a with
    | inl x =>
      cases b with
      | inl y =>
        cases c with
        | inl z => exact P.trans x y z
        | inr z => simp [sumCmp]
      | inr y => cases c <;> simp [sumCmp]
    | inr x =>
      cases b with
      | inl y => simp [sumCmp]
      | inr y =>
        cases c with
        | inl z => simp [sumCmp]
        | inr z => exact Q.trans x y z

/-- An order on lists in which the empty list (a release) is above every other. -/
theorem total_emptyTop {α : Type} {cmp f : List α → List α → Ordering} (L : IsTotalPreorder cmp)
    (nil : f [] [] = .eq) (left : ∀ y ys, f [] (y :: ys) = .gt)
    (right : ∀ x xs, f (x :: xs) [] = .lt)
    (both : ∀ x xs y ys, f (x :: xs) (y :: ys) = cmp (x :: xs) (y :: ys)) :
    IsTotalPreorder f := by
  refine ⟨fun a => ?_, fun a b => ?_, fun a b c => ?_⟩
  · cases a with
    | nil => exact nil
    | cons x xs => rw [both]; exact L.refl _
  · cases a with
    | nil =>
      cases b with
      | nil => rw [nil]; rfl
      | cons y ys => rw [left, right]; rfl
    | cons x xs =>
      cases b with
      | nil => rw [left, right]; rfl
      | cons y ys => rw [both, both]; exact L.swap _ _
  · cases a with
    | nil =>
      cases b with
      | nil => exact fun _ h => h
      | cons y ys => simp [left]
    | cons x xs =>
      cases b with
      | nil =>
        cases c with
        | nil => exact fun h _ => h
        | cons z zs => simp [left]
      | cons y ys =>
        cases c with
        | nil => simp [right]
        | cons z zs => rw [both, both, both]; exact L.trans _ _ _

theorem mapM_isSome {α β : Type} {f : α → Option β} {l : List α}
    (h : ∀ x ∈ l, (f x).isSome = true) : ∃ ys, l.mapM f = some ys := by
  induction l with
  | nil => exact ⟨[], by simp⟩
  | cons x xs ih =>
    obtain ⟨y, hy⟩ := Option.isSome_iff_exists.mp (h x (List.mem_cons_self ..))
    obtain ⟨ys, hys⟩ := ih fun z hz => h z (List.mem_cons_of_mem _ hz)
    exact ⟨y :: ys, by simp [List.mapM_cons, hy, hys]⟩

section Trim

theorem all_of_dropWhile_nil {α : Type} {p : α → Bool} {l : List α} (h : l.dropWhile p = []) :
    ∀ x ∈ l, p x = true := by
  induction l with
  | nil => simp
  | cons y ys ih =>
    by_cases hy : p y = true
    · rw [List.dropWhile_cons_of_pos hy] at h
      intro x hx
      rcases List.mem_cons.mp hx with rfl | hx
      · exact hy
      · exact ih h x hx
    · rw [List.dropWhile_cons_of_neg hy] at h
      cases h

/-- Text that neither starts nor ends with whitespace is its own `trim`. -/
theorem trim_eq_self {s : Str} (first : ∀ c, s.head? = some c → isSpace c = false)
    (last : ∀ c, s.getLast? = some c → isSpace c = false) : trim s = s := by
  have h : ∀ t : Str, (∀ c, t.head? = some c → isSpace c = false) → trimStart t = t := by
    intro t ht
    cases t with
    | nil => rfl
    | cons c cs => simp [trimStart, ht c rfl]
  rw [trim, h s first, h s.reverse (by simpa using last), List.reverse_reverse]

theorem trim_of_no_space {s : Str} (h : ∀ c ∈ s, isSpace c = false) : trim s = s :=
  trim_eq_self (fun c hc => h c (List.mem_of_head? hc))
    (fun c hc => h c (List.mem_of_getLast? hc))

/-- Trimming the end keeps a last character that is not whitespace. -/
theorem trim_getLast {s : Str} {c : Char} (h : s.getLast? = some c) (hc : isSpace c = false) :
    (trim s).getLast? = some c := by
  obtain ⟨init, rfl⟩ := List.getLast?_eq_some_iff.mp h
  have hstart : ∃ init', trimStart (init ++ [c]) = init' ++ [c] := by
    simp only [trimStart, List.dropWhile_append]
    split
    · exact ⟨[], by simp [hc]⟩
    · exact ⟨_, rfl⟩
  obtain ⟨init', h'⟩ := hstart
  rw [trim, h']
  simp [trimStart, hc]

theorem trimStart_head {s : Str} {c : Char} (h : (trimStart s).head? = some c) :
    isSpace c = false := by
  have := List.head?_dropWhile_not isSpace s
  rw [trimStart] at h
  rw [h] at this
  simpa using this

/-- Trimming the end keeps the first character of `trimStart`. -/
theorem trim_cons {s cs : Str} {c : Char} (h : trimStart s = c :: cs) :
    ∃ rest, trim s = c :: rest := by
  have hc : isSpace c = false := trimStart_head (s := s) (by rw [h]; rfl)
  rw [trim, h]
  simp only [List.reverse_cons, trimStart, List.dropWhile_append]
  split
  · exact ⟨[], by simp [hc]⟩
  · exact ⟨_, by rw [List.reverse_append]; rfl⟩

theorem trim_head {s : Str} {c : Char} (h : (trim s).head? = some c) : isSpace c = false := by
  cases hs : trimStart s with
  | nil =>
    rw [trim, hs] at h
    simp [trimStart] at h
  | cons d ds =>
    obtain ⟨rest, hr⟩ := trim_cons hs
    rw [hr] at h
    cases h
    exact trimStart_head (s := s) (by rw [hs]; rfl)

theorem trim_last {s : Str} {c : Char} (h : (trim s).getLast? = some c) : isSpace c = false := by
  rw [trim, List.getLast?_reverse] at h
  exact trimStart_head h

theorem trim_trim (s : Str) : trim (trim s) = trim s :=
  trim_eq_self (fun _ => trim_head) (fun _ => trim_last)

/-- `trim` removes exactly the whitespace around text with non-space ends. -/
theorem trim_around {before after body : Str} {o c : Char}
    (hb : ∀ x ∈ before, isSpace x = true) (ha : ∀ x ∈ after, isSpace x = true)
    (ho : isSpace o = false) (hc : isSpace c = false) :
    trim (before ++ o :: body ++ c :: after) = o :: body ++ [c] := by
  have drop : ∀ (ws : Str), (∀ x ∈ ws, isSpace x = true) → ∀ (d : Char) (t : Str),
      isSpace d = false → trimStart (ws ++ d :: t) = d :: t := by
    intro ws hws d t hd
    rw [trimStart, List.dropWhile_append_of_pos hws]
    simp [hd]
  rw [trim, List.append_assoc, List.cons_append, drop before hb o _ ho]
  have rev : (o :: (body ++ c :: after)).reverse = after.reverse ++ c :: (body.reverse ++ [o]) := by
    simp
  rw [rev, drop after.reverse (by simpa using ha) c _ hc]
  simp

end Trim

section Split

theorem splitOnP_ne_nil (p : Char → Bool) (s : Str) : splitOnP p s ≠ [] := by
  cases s with
  | nil => simp [splitOnP]
  | cons c cs =>
    simp only [splitOnP]
    split
    · simp
    · split <;> simp

theorem splitOnP_cons_sep {p : Char → Bool} {c : Char} (h : p c = true) (cs : Str) :
    splitOnP p (c :: cs) = [] :: splitOnP p cs := by
  simp [splitOnP, h]

theorem splitOnP_cons_other {p : Char → Bool} {c : Char} (h : p c = false) {cs piece : Str}
    {rest : List Str} (split : splitOnP p cs = piece :: rest) :
    splitOnP p (c :: cs) = (c :: piece) :: rest := by
  simp [splitOnP, h, split]

/-- A text without separators is one piece. -/
theorem splitOnP_none {p : Char → Bool} {s : Str} (h : ∀ c ∈ s, p c = false) :
    splitOnP p s = [s] := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    exact splitOnP_cons_other (h c (List.mem_cons_self ..))
      (ih fun x hx => h x (List.mem_cons_of_mem _ hx))

/-- A separator after separator-free text ends the first piece. -/
theorem splitOnP_first {p : Char → Bool} {a b : Str} {sep : Char} (ha : ∀ c ∈ a, p c = false)
    (hs : p sep = true) : splitOnP p (a ++ sep :: b) = a :: splitOnP p b := by
  induction a with
  | nil => exact splitOnP_cons_sep hs b
  | cons c cs ih =>
    exact splitOnP_cons_other (ha c (List.mem_cons_self ..))
      (ih fun x hx => ha x (List.mem_cons_of_mem _ hx))

theorem splitOnce_none {sep : Char} {s : Str} (h : ∀ c ∈ s, c ≠ sep) :
    splitOnce sep s = none := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    have hc : (c == sep) = false := beq_false_of_ne (h c (List.mem_cons_self ..))
    simp [splitOnce, hc, ih fun x hx => h x (List.mem_cons_of_mem _ hx)]

theorem splitOnce_first {sep : Char} {a b : Str} (ha : ∀ c ∈ a, c ≠ sep) :
    splitOnce sep (a ++ sep :: b) = some (a, b) := by
  induction a with
  | nil => simp [splitOnce]
  | cons c cs ih =>
    have hc : (c == sep) = false := beq_false_of_ne (ha c (List.mem_cons_self ..))
    simp [splitOnce, hc, ih fun x hx => ha x (List.mem_cons_of_mem _ hx)]

theorem splitOnce_spec {sep : Char} {s a b : Str} (h : splitOnce sep s = some (a, b)) :
    s = a ++ sep :: b ∧ ∀ c ∈ a, c ≠ sep := by
  induction s generalizing a with
  | nil => simp [splitOnce] at h
  | cons c cs ih =>
    by_cases hc : c = sep
    · subst hc
      simp [splitOnce] at h
      obtain ⟨rfl, rfl⟩ := h
      simp
    · simp only [splitOnce, beq_false_of_ne hc, Bool.false_eq_true, ite_false,
        Option.map_eq_some_iff, Prod.mk.injEq, Prod.exists] at h
      obtain ⟨x, y, found, rfl, rfl⟩ := h
      obtain ⟨rfl, free⟩ := ih found
      exact ⟨rfl, fun d hd => by
        rcases List.mem_cons.mp hd with rfl | hd
        · exact hc
        · exact free d hd⟩

theorem splitOnce_eq_none {sep : Char} {s : Str} (h : splitOnce sep s = none) :
    ∀ c ∈ s, c ≠ sep := by
  induction s with
  | nil => simp
  | cons c cs ih =>
    by_cases hc : c = sep
    · subst hc; simp [splitOnce] at h
    · simp only [splitOnce, beq_false_of_ne hc, Bool.false_eq_true, ite_false,
        Option.map_eq_none_iff] at h
      intro d hd
      rcases List.mem_cons.mp hd with rfl | hd
      · exact hc
      · exact ih h d hd

end Split

end Deps.Proofs
