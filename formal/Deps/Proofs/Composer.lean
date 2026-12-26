import Deps.Spec.Composer
import Deps.Proofs.Order

/-!
# Proofs for `Deps.Spec.Composer`
-/

namespace Deps.Proofs

open Deps.Model Deps.Spec

namespace ComposerAux

open Deps.Model.Composer

/-! ## Characters -/

/-- The characters `isVersionToken` accepts. -/
def isTok (c : Char) : Bool :=
  c.isAlphanum || c == '.' || c == '-' || c == '_' || c == '+' || c == '*'

/-- Printable ASCII other than the separators of a requirement. -/
def Plain (c : Char) : Prop :=
  33 ≤ c.toNat ∧ c.toNat ≤ 126 ∧ c ≠ ',' ∧ c ≠ '|' ∧ c ≠ '#'

theorem alpha_range {c : Char} (h : c.isAlpha = true) :
    (65 ≤ c.toNat ∧ c.toNat ≤ 90) ∨ (97 ≤ c.toNat ∧ c.toNat ≤ 122) := by
  simp only [Char.isAlpha, Char.isUpper, Char.isLower, Bool.or_eq_true,
    Bool.and_eq_true, decide_eq_true_eq, ge_iff_le, UInt32.le_iff_toNat_le] at h
  exact h

theorem digit_range {c : Char} (h : c.isDigit = true) : 48 ≤ c.toNat ∧ c.toNat ≤ 57 := by
  simp only [Char.isDigit, Bool.and_eq_true, decide_eq_true_eq, ge_iff_le,
    UInt32.le_iff_toNat_le] at h
  exact h

theorem ne_of_toNat {c d : Char} (h : c.toNat ≠ d.toNat) : c ≠ d :=
  fun e => h (e ▸ rfl)

theorem plain_of_range {c : Char} (h₁ : 33 ≤ c.toNat) (h₂ : c.toNat ≤ 126) (h₃ : c.toNat ≠ 44)
    (h₄ : c.toNat ≠ 124) (h₅ : c.toNat ≠ 35) : Plain c :=
  ⟨h₁, h₂, ne_of_toNat h₃, ne_of_toNat h₄, ne_of_toNat h₅⟩

theorem plain_alpha {c : Char} (h : c.isAlpha = true) : Plain c := by
  have := alpha_range h
  exact plain_of_range (by omega) (by omega) (by omega) (by omega) (by omega)

theorem plain_digit {c : Char} (h : c.isDigit = true) : Plain c := by
  have := digit_range h
  exact plain_of_range (by omega) (by omega) (by omega) (by omega) (by omega)

theorem plain_tok {c : Char} (h : isTok c = true) : Plain c := by
  simp only [isTok, Char.isAlphanum, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with (((((h | h) | rfl) | rfl) | rfl) | rfl) | rfl
  · exact plain_alpha h
  · exact plain_digit h
  all_goals exact plain_of_range (by decide) (by decide) (by decide) (by decide) (by decide)

theorem plain_op {c : Char} (h : isOperatorChar c = true) : Plain c := by
  simp only [isOperatorChar, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with ((((rfl | rfl) | rfl) | rfl) | rfl) | rfl
  all_goals exact plain_of_range (by decide) (by decide) (by decide) (by decide) (by decide)

theorem not_space_plain {c : Char} (h : Plain c) : isSpace c = false := by
  obtain ⟨h₁, h₂, -⟩ := h
  simp only [isSpace, Bool.or_eq_false_iff, Bool.and_eq_false_imp, decide_eq_true_eq,
    decide_eq_false_iff_not, beq_eq_false_iff_ne]
  omega

/-! ## Stability flags -/

theorem alpha_of_toLower {c : Char} (h : c.toLower.isAlpha = true) : c.isAlpha = true := by
  unfold Char.toLower at h
  split at h
  · next upper =>
    simp only [Char.isAlpha, Char.isUpper, Bool.or_eq_true, decide_eq_true_eq]
    exact Or.inl upper
  · exact h

theorem flag_alpha {word : Str} (h : (parseStability word).isSome = true) :
    ∀ x ∈ word, x.isAlpha = true := by
  intro x hx
  have hm : x.toLower ∈ word.map Char.toLower := List.mem_map_of_mem hx
  apply alpha_of_toLower
  unfold parseStability at h
  generalize word.map Char.toLower = lower at h hm
  have known : ∀ w : Str, (lower == w) = true → w.all Char.isAlpha = true →
      x.toLower.isAlpha = true := by
    intro w e hw
    rw [beq_iff_eq.mp e] at hm
    exact List.all_eq_true.mp hw _ hm
  dsimp only at h
  split at h
  · next e => exact known _ e (by decide)
  split at h
  · next e => exact known _ e (by decide)
  split at h
  · next e => exact known _ e (by decide)
  split at h
  · next e => exact known _ e (by decide)
  split at h
  · next e => exact known _ e (by decide)
  simp at h

theorem takeWhile_all {p : Char → Bool} {s : Str} (h : ∀ c ∈ s, p c = true) :
    s.takeWhile p = s := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    rw [List.takeWhile_cons_of_pos (h c (List.mem_cons_self ..)),
      ih fun x hx => h x (List.mem_cons_of_mem _ hx)]

theorem takeWhile_stop {p : Char → Bool} {a b : Str} {c : Char} (ha : ∀ x ∈ a, p x = true)
    (hc : p c = false) : (a ++ c :: b).takeWhile p = a := by
  rw [List.takeWhile_append_of_pos ha]
  simp [hc]

theorem ne_at {s : Str} (h : '@' ∉ s) : ∀ c ∈ s, (c != '@') = true :=
  fun _ hc => bne_iff_ne.mpr fun e => h (e ▸ hc)

theorem stripFlag_none {r : Str} (h : '@' ∉ r) : stripFlag r = (r, none) := by
  have ht : r.reverse.takeWhile (· != '@') = r.reverse :=
    takeWhile_all fun c hc => ne_at h c (List.mem_reverse.mp hc)
  simp [stripFlag, ht]

theorem at_not_flag {word : Str} (h : (parseStability word).isSome = true) : '@' ∉ word :=
  fun hm => absurd (flag_alpha h _ hm) (by decide)

theorem stripFlag_flag {p word : Str} (h : (parseStability word).isSome = true) :
    (stripFlag (p ++ '@' :: word)).1 = p := by
  have ht : (p ++ '@' :: word).reverse.takeWhile (· != '@') = word.reverse := by
    have : (p ++ '@' :: word).reverse = word.reverse ++ '@' :: p.reverse := by simp
    rw [this]
    exact takeWhile_stop (fun c hc => ne_at (at_not_flag h) c (List.mem_reverse.mp hc)) (by decide)
  have hlen : (word.length == (p ++ '@' :: word).length) = false := by
    apply beq_false_of_ne
    simp only [List.length_append, List.length_cons]
    omega
  have htake : (p ++ '@' :: word).length - word.length - 1 = p.length := by
    simp only [List.length_append, List.length_cons]
    omega
  obtain ⟨floor, hf⟩ := Option.isSome_iff_exists.mp h
  simp only [stripFlag, ht, List.reverse_reverse, hlen, Bool.false_eq_true, ite_false, hf, htake]
  simp

theorem stripFlag_sep {p w : Str} {s : Char} (hs : s = ' ' ∨ s = ',') (hw : '@' ∉ w) :
    (stripFlag (p ++ s :: w)).1 = p ++ s :: w := by
  have hsat : (s != '@') = true := by rcases hs with rfl | rfl <;> decide
  have hsa : s.isAlpha = false := by rcases hs with rfl | rfl <;> decide
  have mem : s ∈ ((p ++ s :: w).reverse.takeWhile (· != '@')).reverse := by
    have : (p ++ s :: w).reverse = w.reverse ++ s :: p.reverse := by simp
    rw [this, List.mem_reverse,
      List.takeWhile_append_of_pos fun c hc => ne_at hw c (List.mem_reverse.mp hc),
      List.takeWhile_cons_of_pos (p := fun c => c != '@') hsat]
    simp
  have none_flag : parseStability ((p ++ s :: w).reverse.takeWhile (· != '@')).reverse = none := by
    cases h : parseStability ((p ++ s :: w).reverse.takeWhile (· != '@')).reverse with
    | none => rfl
    | some f =>
      have := flag_alpha (word := ((p ++ s :: w).reverse.takeWhile (· != '@')).reverse)
        (by rw [h]; rfl) s mem
      rw [hsa] at this
      cases this
  unfold stripFlag
  dsimp only
  rw [none_flag]
  split <;> rfl

theorem stripFlag_spec (r : Str) :
    ∃ f : Str, (f = [] ∨ ∃ word, f = '@' :: word ∧ (parseStability word).isSome = true) ∧
      r = (stripFlag r).1 ++ f := by
  have keep : stripFlag r = (r, none) →
      ∃ f : Str, (f = [] ∨ ∃ word, f = '@' :: word ∧ (parseStability word).isSome = true) ∧
        r = (stripFlag r).1 ++ f :=
    fun e => ⟨[], Or.inl rfl, by rw [e, List.append_nil]⟩
  generalize hflag : (r.reverse.takeWhile (· != '@')).reverse = flag
  by_cases hlen : flag.length = r.length
  · exact keep (by simp [stripFlag, hflag, hlen])
  cases hp : parseStability flag with
  | none => exact keep (by simp [stripFlag, hflag, hlen, hp])
  | some floor =>
    have split : r.reverse = r.reverse.takeWhile (· != '@') ++
        r.reverse.dropWhile (· != '@') := (List.takeWhile_append_dropWhile ..).symm
    cases hd : r.reverse.dropWhile (· != '@') with
    | nil =>
      rw [hd, List.append_nil] at split
      rw [← split, List.reverse_reverse] at hflag
      exact absurd (hflag ▸ rfl) hlen
    | cons d ds =>
      have hda : d = '@' := by
        have := List.head?_dropWhile_not (· != '@') r.reverse
        rw [hd] at this
        simpa using this
      rw [hd, hda] at split
      have hr : r = ds.reverse ++ '@' :: flag := by
        have := congrArg List.reverse split
        rw [List.reverse_reverse, List.reverse_append, hflag] at this
        simpa using this
      have hs : (parseStability flag).isSome = true := by rw [hp]; rfl
      refine ⟨'@' :: flag, Or.inr ⟨flag, rfl, hs⟩, ?_⟩
      conv => rhs; rw [hr, stripFlag_flag hs]
      exact hr

theorem getLast?_append_ne {a b : Str} (h : b ≠ []) : (a ++ b).getLast? = b.getLast? := by
  rw [List.getLast?_append, List.getLast?_eq_some_getLast h, Option.some_or]

/-! ## Words -/

/-- No operator, or one that Composer knows. -/
def IsOp (op : Str) : Prop := op = [] ∨ op ∈ knownOperators

/-- The optional `v` of a version. -/
def IsPre (pre : Str) : Prop := pre = [] ∨ pre = ['v'] ∨ pre = ['V']

/-- A version without its `v`: a digit or a wildcard first, then token characters. -/
def IsCore (core : Str) : Prop :=
  (∃ h t, core = h :: t ∧ (h.isDigit = true ∨ h = '*' ∨ h = 'x' ∨ h = 'X')) ∧
    ∀ x ∈ core, isTok x = true

/-- No stability flag, or one. -/
def IsFlag (f : Str) : Prop :=
  f = [] ∨ ∃ word, f = '@' :: word ∧ (parseStability word).isSome = true

/-- The shape of a single recognised constraint. -/
def Word (w : Str) : Prop :=
  ∃ op pre core flag : Str, w = op ++ pre ++ core ++ flag ∧ IsOp op ∧ IsPre pre ∧ IsCore core ∧
    IsFlag flag

theorem op_chars {op : Str} (h : IsOp op) : ∀ c ∈ op, isOperatorChar c = true := by
  rcases h with rfl | h
  · simp
  have : knownOperators.all (fun o => o.all isOperatorChar) = true := by decide
  exact List.all_eq_true.mp (List.all_eq_true.mp this op h)

theorem pre_chars {pre : Str} (h : IsPre pre) : ∀ c ∈ pre, c = 'v' ∨ c = 'V' := by
  rcases h with rfl | rfl | rfl <;> simp

theorem plain_stemChars {op pre core : Str} (ho : IsOp op) (hp : IsPre pre) (hc : IsCore core) :
    ∀ c ∈ op ++ pre ++ core, Plain c ∧ c ≠ '@' := by
  intro c hm
  rcases List.mem_append.mp hm with hm | hm
  · rcases List.mem_append.mp hm with hm | hm
    · have h := op_chars ho c hm
      exact ⟨plain_op h, fun e => by rw [e] at h; exact absurd h (by decide)⟩
    · rcases pre_chars hp c hm with rfl | rfl
      all_goals exact ⟨plain_alpha (by decide), by decide⟩
  · have h := hc.2 c hm
    exact ⟨plain_tok h, fun e => by rw [e] at h; exact absurd h (by decide)⟩

theorem word_chars {w : Str} (h : Word w) : ∀ c ∈ w, Plain c := by
  obtain ⟨op, pre, core, flag, rfl, ho, hp, hc, hf⟩ := h
  intro c hm
  rcases List.mem_append.mp hm with hm | hm
  · exact (plain_stemChars ho hp hc c hm).1
  rcases hf with rfl | ⟨word, rfl, hw⟩
  · cases hm
  rcases List.mem_cons.mp hm with rfl | hm
  · exact plain_of_range (by decide) (by decide) (by decide) (by decide) (by decide)
  · exact plain_alpha (flag_alpha hw c hm)

theorem core_ne_nil {core : Str} (h : IsCore core) : core ≠ [] := by
  obtain ⟨⟨a, t, rfl, -⟩, -⟩ := h
  simp

theorem word_ne_nil {w : Str} (h : Word w) : w ≠ [] := by
  obtain ⟨op, pre, core, flag, rfl, -, -, hc, -⟩ := h
  simp [core_ne_nil hc]

/-- A character that starts a word: an operator, `v`, a digit or a wildcard. -/
theorem word_head {w : Str} (h : Word w) :
    ∃ a t, w = a :: t ∧ (isOperatorChar a = true ∨ a = 'v' ∨ a = 'V' ∨ a.isDigit = true ∨
      a = '*' ∨ a = 'x' ∨ a = 'X') := by
  obtain ⟨op, pre, core, flag, rfl, ho, hp, ⟨⟨a, t, rfl, ha⟩, -⟩, -⟩ := h
  cases op with
  | cons o os => exact ⟨o, _, rfl, Or.inl (op_chars ho o (List.mem_cons_self ..))⟩
  | nil =>
    cases pre with
    | cons p ps =>
      refine ⟨p, _, rfl, Or.inr ?_⟩
      rcases pre_chars hp p (List.mem_cons_self ..) with h | h
      · exact Or.inl h
      · exact Or.inr (Or.inl h)
    | nil => exact ⟨a, _, rfl, Or.inr (Or.inr (Or.inr ha))⟩

theorem word_head_ne {w : Str} (h : Word w) {d : Char} (hd : isOperatorChar d = false ∧
    d ≠ 'v' ∧ d ≠ 'V' ∧ d.isDigit = false ∧ d ≠ '*' ∧ d ≠ 'x' ∧ d ≠ 'X') :
    w.head? ≠ some d := by
  obtain ⟨a, t, rfl, ha⟩ := word_head h
  intro e
  cases e
  obtain ⟨h₁, h₂, h₃, h₄, h₅, h₆, h₇⟩ := hd
  rcases ha with ha | ha | ha | ha | ha | ha | ha
  · rw [h₁] at ha; cases ha
  · exact h₂ ha
  · exact h₃ ha
  · rw [h₄] at ha; cases ha
  · exact h₅ ha
  · exact h₆ ha
  · exact h₇ ha

theorem word_ne_dash {w : Str} (h : Word w) : w ≠ ['-'] :=
  fun e => word_head_ne h (d := '-') (by decide) (by rw [e]; rfl)

/-- A word ends with a token character, so it never ends with an operator. -/
theorem word_last {w : Str} (h : Word w) {c : Char} (hc : w.getLast? = some c) :
    (c == '>' || c == '<' || c == '=') = false := by
  have tok : isTok c = true ∨ c.isAlpha = true := by
    obtain ⟨op, pre, core, flag, rfl, -, -, hcore, hf⟩ := h
    rcases hf with rfl | ⟨word, rfl, hw⟩
    · rw [List.append_nil, getLast?_append_ne (core_ne_nil hcore)] at hc
      exact Or.inl (hcore.2 c (List.mem_of_getLast? hc))
    · rw [getLast?_append_ne (b := '@' :: word) (by simp)] at hc
      have : word ≠ [] := by
        rintro rfl
        exact absurd hw (by decide)
      rw [List.getLast?_cons_of_ne_nil this] at hc
      exact Or.inr (flag_alpha hw c (List.mem_of_getLast? hc))
  rcases tok with h | h
  all_goals
    simp only [Bool.or_eq_false_iff, beq_eq_false_iff_ne]
    refine ⟨⟨?_, ?_⟩, ?_⟩ <;> rintro rfl <;> exact absurd h (by decide)

theorem stripV_cons_other {a : Char} {t : Str} (h : a ≠ 'v' ∧ a ≠ 'V') :
    stripV (a :: t) = a :: t := by
  simp [stripV, h.1, h.2]

theorem stripV_core {core rest : Str} (h : IsCore core) : stripV (core ++ rest) = core ++ rest := by
  obtain ⟨⟨a, t, rfl, ha⟩, -⟩ := h
  refine stripV_cons_other ?_
  rcases ha with ha | rfl | rfl | rfl
  · constructor <;> rintro rfl <;> exact absurd ha (by decide)
  all_goals exact ⟨by decide, by decide⟩

/-- `stripV` removes the `v` of a bare version and nothing of an operator clause. -/
theorem stripV_parts {op pre core rest : Str} (ho : IsOp op) (hp : IsPre pre) (hc : IsCore core) :
    stripV (op ++ pre ++ core ++ rest) = op ++ (if op = [] then [] else pre) ++ core ++ rest := by
  cases op with
  | cons o os =>
    have h := op_chars ho o (List.mem_cons_self ..)
    have : o ≠ 'v' ∧ o ≠ 'V' := by
      constructor <;> rintro rfl <;> exact absurd h (by decide)
    simp only [List.cons_append, reduceCtorEq, ite_false]
    exact stripV_cons_other this
  | nil =>
    simp only [List.nil_append, ite_true]
    rcases hp with rfl | rfl | rfl
    · exact stripV_core hc
    all_goals rfl

theorem pre_if {op pre : Str} (hp : IsPre pre) : IsPre (if op = [] then [] else pre) := by
  split
  · exact Or.inl rfl
  · exact hp

theorem stripV_word {w : Str} (h : Word w) : Word (stripV w) := by
  obtain ⟨op, pre, core, flag, rfl, ho, hp, hc, hf⟩ := h
  rw [stripV_parts ho hp hc]
  exact ⟨op, _, core, flag, rfl, ho, pre_if hp, hc, hf⟩

theorem stripV_stripV {w : Str} (h : Word w) : stripV (stripV w) = stripV w := by
  obtain ⟨op, pre, core, flag, rfl, ho, hp, hc, hf⟩ := h
  rw [stripV_parts ho hp hc, stripV_parts ho (pre_if hp) hc]
  cases op <;> simp

/-- The word without its stability flag. -/
def unflag (w : Str) : Str := (stripFlag w).1

theorem unflag_parts {op pre core flag : Str} (ho : IsOp op) (hp : IsPre pre) (hc : IsCore core)
    (hf : IsFlag flag) : unflag (op ++ pre ++ core ++ flag) = op ++ pre ++ core := by
  have noat : '@' ∉ op ++ pre ++ core := fun hm => (plain_stemChars ho hp hc _ hm).2 rfl
  rcases hf with rfl | ⟨word, rfl, hw⟩
  · rw [List.append_nil, unflag, stripFlag_none noat]
  · exact stripFlag_flag hw

theorem unflag_word {w : Str} (h : Word w) : Word (unflag w) := by
  obtain ⟨op, pre, core, flag, rfl, ho, hp, hc, hf⟩ := h
  rw [unflag_parts ho hp hc hf]
  exact ⟨op, pre, core, [], (List.append_nil _).symm, ho, hp, hc, Or.inl rfl⟩

/-- A clause as `strip_branch_affixes` leaves it, when it is not a wildcard. -/
def stem (w : Str) : Str := unflag (stripV w)

theorem stem_parts {op pre core flag : Str} (ho : IsOp op) (hp : IsPre pre) (hc : IsCore core)
    (hf : IsFlag flag) : stem (op ++ pre ++ core ++ flag) =
      op ++ (if op = [] then [] else pre) ++ core := by
  rw [stem, stripV_parts ho hp hc, unflag_parts ho (pre_if hp) hc hf]

theorem stem_ne_nil {w : Str} (h : Word w) : stem w ≠ [] := by
  obtain ⟨op, pre, core, flag, rfl, ho, hp, hc, hf⟩ := h
  rw [stem_parts ho hp hc hf]
  simp [core_ne_nil hc]

theorem stem_chars {w : Str} (h : Word w) : ∀ c ∈ stem w, Plain c := by
  obtain ⟨op, pre, core, flag, rfl, ho, hp, hc, hf⟩ := h
  rw [stem_parts ho hp hc hf]
  exact fun c hm => (plain_stemChars ho (pre_if hp) hc c hm).1

theorem stem_stripV {w : Str} (h : Word w) : stem (stripV w) = stem w := by
  rw [stem, stripV_stripV h, stem]

theorem stem_unflag {w : Str} (h : Word w) : stem (unflag w) = stem w := by
  obtain ⟨op, pre, core, flag, rfl, ho, hp, hc, hf⟩ := h
  rw [unflag_parts ho hp hc hf, stem_parts ho hp hc hf]
  have := stem_parts ho hp hc (flag := []) (Or.inl rfl)
  rwa [List.append_nil] at this

theorem trim_word {w : Str} (h : Word w) : trim w = w :=
  trim_of_no_space fun c hc => not_space_plain (word_chars h c hc)

/-- Whether every dot segment is a wildcard. -/
def wild (s : Str) : Bool := (splitOnP (· == '.') s).all Heuristic.isWildcard

theorem wild_of_isWildcard {s : Str} (h : Heuristic.isWildcard s = true) : wild s = true := by
  simp only [Heuristic.isWildcard, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with (rfl | rfl) | rfl <;> decide

/-- A word that matches everything: a bare `*`, `x` or `X`, with or without a flag. -/
def matchAll (w : Str) : Bool := stripV w == w && Heuristic.isWildcard (stem w)

theorem composerStem_eq (w : Str) : composerStem w =
    if (splitComparator (stripV w)).isSome then stripV w
    else if stripV w ≠ w ∧ wild (stem w) = true then 'v' :: stem w else stem w := by
  unfold composerStem stem unflag
  split
  iterate 4
    · next h =>
      rw [h]
      unfold splitComparator
      split <;> simp_all
  next h₁ h₂ h₃ h₄ =>
  have none_ : splitComparator (stripV w) = none := by
    unfold splitComparator
    split
    · exact absurd ‹_› (h₁ _)
    · exact absurd ‹_› (h₂ _)
    · exact absurd ‹_› (h₄ _)
    · exact absurd ‹_› (h₂ _)
    · exact absurd ‹_› (h₁ _)
    · exact absurd ‹_› (h₂ _)
    · exact absurd ‹_› (h₃ _)
    · exact absurd ‹_› (h₃ _)
    · rfl
  rw [none_]
  rfl

theorem parse_isSome (s : Str) : (parseComparator s).isSome = (splitComparator s).isSome := by
  simp [parseComparator]

/-- A comparator word keeps its flag, and is no wildcard. -/
theorem word_comparator {w : Str} (h : Word w) (hc : (splitComparator (stripV w)).isSome = true) :
    wild (stem w) = false := by
  obtain ⟨op, pre, core, flag, rfl, ho, hp, hcore, hf⟩ := h
  rw [stripV_parts ho hp hcore] at hc
  rw [stem_parts ho hp hcore hf]
  cases op with
  | nil =>
    obtain ⟨⟨d, t, rfl, hd⟩, -⟩ := hcore
    have : splitComparator (d :: t ++ flag) = none := by
      have ne : d ≠ '>' ∧ d ≠ '<' ∧ d ≠ '!' ∧ d ≠ '=' := by
        rcases hd with hd | rfl | rfl | rfl
        · refine ⟨?_, ?_, ?_, ?_⟩ <;> rintro rfl <;> exact absurd hd (by decide)
        all_goals decide
      unfold splitComparator
      split <;> simp_all
    simp only [ite_true, List.nil_append] at hc
    rw [this] at hc
    cases hc
  | cons o os =>
    have hop := op_chars ho o (List.mem_cons_self ..)
    have ne : o ≠ '.' ∧ o ≠ 'x' ∧ o ≠ 'X' ∧ o ≠ '*' := by
      refine ⟨?_, ?_, ?_, ?_⟩ <;> rintro rfl <;> exact absurd hop (by decide)
    simp only [List.cons_append]
    obtain ⟨piece, rest, e⟩ := List.exists_cons_of_ne_nil
      (splitOnP_ne_nil (· == '.') (os ++ (if o :: os = [] then [] else pre) ++ core))
    rw [wild, splitOnP_cons_other (p := (· == '.')) (beq_false_of_ne ne.1) e]
    simp [Heuristic.isWildcard, ne.2.1, ne.2.2.1, ne.2.2.2]

theorem stripAffixes_word {w : Str} (h : Word w) :
    stripAffixes w = if matchAll w then none
      else if wild (stem w) then some anyNumericVersion else some (composerStem w) := by
  have hne : (stripV w).isEmpty = false := by
    simp [word_ne_nil (stripV_word h)]
  have hstem : trim (stripFlag (stripV w)).1 = stem w :=
    trim_of_no_space fun c hc => not_space_plain (stem_chars h c hc)
  have hs : (stem w).isEmpty = false := by simp [stem_ne_nil h]
  simp only [stripAffixes, trim_word h, hne, Bool.false_eq_true, ite_false, hstem, hs,
    Bool.false_or, parse_isSome]
  rw [composerStem_eq]
  cases hc : (splitComparator (stripV w)).isSome with
  | true =>
    have nw := word_comparator h hc
    have nm : matchAll w = false := by
      rw [matchAll, Bool.and_eq_false_iff]
      refine Or.inr (Bool.eq_false_iff.mpr fun hw => ?_)
      rw [wild_of_isWildcard hw] at nw
      cases nw
    simp only [ite_true, nm, nw, Bool.false_eq_true, ite_false]
  | false =>
    simp only [Bool.false_eq_true, ite_false]
    show (if matchAll w then none
      else if wild (stem w) then some anyNumericVersion else some (stem w)) = _
    cases hw : wild (stem w) <;> simp

theorem stem_no_space {w : Str} (h : Word w) : ∀ c ∈ composerStem w, isSpace c = false := by
  intro c hc
  rw [composerStem_eq] at hc
  split at hc
  · exact not_space_plain (word_chars (stripV_word h) c hc)
  split at hc
  · rcases List.mem_cons.mp hc with rfl | hc
    · decide
    exact not_space_plain (stem_chars h c hc)
  · exact not_space_plain (stem_chars h c hc)

theorem stem_nonempty {w : Str} (h : Word w) : composerStem w ≠ [] := by
  rw [composerStem_eq]
  split
  · exact word_ne_nil (stripV_word h)
  split
  · simp
  · exact stem_ne_nil h

theorem wild_composerStem {w : Str} (h : Word w) (hw : wild (stem w) = false) :
    wild (composerStem w) = false := by
  rw [composerStem_eq]
  split
  · next hc =>
    obtain ⟨op, pre, core, flag, rfl, ho, hp, hcore, hf⟩ := h
    rw [stripV_parts ho hp hcore] at hc ⊢
    cases op with
    | nil =>
      obtain ⟨⟨d, t, rfl, hd⟩, -⟩ := hcore
      have : splitComparator (d :: t ++ flag) = none := by
        have ne : d ≠ '>' ∧ d ≠ '<' ∧ d ≠ '!' ∧ d ≠ '=' := by
          rcases hd with hd | rfl | rfl | rfl
          · refine ⟨?_, ?_, ?_, ?_⟩ <;> rintro rfl <;> exact absurd hd (by decide)
          all_goals decide
        unfold splitComparator
        split <;> simp_all
      simp only [ite_true, List.nil_append] at hc
      rw [this] at hc
      cases hc
    | cons o os =>
      have hop := op_chars ho o (List.mem_cons_self ..)
      have ne : o ≠ '.' ∧ o ≠ 'x' ∧ o ≠ 'X' ∧ o ≠ '*' := by
        refine ⟨?_, ?_, ?_, ?_⟩ <;> rintro rfl <;> exact absurd hop (by decide)
      simp only [List.cons_append]
      obtain ⟨piece, rest, e⟩ := List.exists_cons_of_ne_nil
        (splitOnP_ne_nil (· == '.') (os ++ (if o :: os = [] then [] else pre) ++ core ++ flag))
      rw [wild, splitOnP_cons_other (p := (· == '.')) (beq_false_of_ne ne.1) e]
      simp [Heuristic.isWildcard, ne.2.1, ne.2.2.1, ne.2.2.2]
  · rw [ite_eq_right (show ¬(stripV w ≠ w ∧ wild (stem w) = true) by simp [hw])]
    exact hw

/-- A clause with more than wildcards has no `v` left. -/
theorem stripV_composerStem {w : Str} (h : Word w) (hw : wild (stem w) = false) :
    stripV (composerStem w) = composerStem w := by
  rw [composerStem_eq]
  split
  · exact stripV_stripV h
  rw [ite_eq_right (show ¬(stripV w ≠ w ∧ wild (stem w) = true) by simp [hw])]
  obtain ⟨op, pre, core, flag, rfl, ho, hp, hc, hf⟩ := h
  rw [stem_parts ho hp hc hf]
  have := stripV_parts (rest := []) ho (pre_if (op := op) hp) hc
  rw [List.append_nil] at this
  rw [this]
  cases op <;> simp

/-! ## A clause is a word -/

theorem core_of_operand {t : Str} (h : isVersionOperand t = true) :
    ∃ pre core, t = pre ++ core ∧ IsPre pre ∧ IsCore core := by
  have hpre : ∃ pre, t = pre ++ stripV t ∧ IsPre pre := by
    cases t with
    | nil => exact ⟨[], rfl, Or.inl rfl⟩
    | cons a as =>
      by_cases hv : a = 'v'
      · exact ⟨['v'], by simp [stripV, hv], Or.inr (Or.inl rfl)⟩
      by_cases hV : a = 'V'
      · exact ⟨['V'], by simp [stripV, hV], Or.inr (Or.inr rfl)⟩
      exact ⟨[], by simp [stripV, hv, hV], Or.inl rfl⟩
  obtain ⟨pre, ht, hp⟩ := hpre
  refine ⟨pre, stripV t, ht, hp, ?_⟩
  unfold isVersionOperand at h
  generalize stripV t = c at h
  have token : ∀ s : Str, isVersionToken s = true → ∀ x ∈ s, isTok x = true := by
    intro s hs x hx
    simp only [isVersionToken, Bool.and_eq_true] at hs
    exact List.all_eq_true.mp hs.2 x hx
  simp only [Bool.or_eq_true, Bool.and_eq_true] at h
  rcases h with h | ⟨hx, htok⟩
  · simp only [isNumericLedVersion, Bool.and_eq_true] at h
    cases c with
    | nil => simp at h
    | cons a as =>
      refine ⟨⟨a, as, rfl, ?_⟩, token _ h.2⟩
      have := h.1
      simp only [Bool.or_eq_true, beq_iff_eq] at this
      rcases this with this | this
      · exact Or.inl this
      · exact Or.inr (Or.inl this)
  · cases c with
    | nil => simp at hx
    | cons a as =>
      refine ⟨⟨a, as, rfl, ?_⟩, token _ htok⟩
      rw [List.takeWhile_cons] at hx
      split at hx
      · simp only [beq_iff_eq, List.cons.injEq] at hx
        rcases hx with ⟨rfl, -⟩ | ⟨rfl, -⟩
        · exact Or.inr (Or.inr (Or.inl rfl))
        · exact Or.inr (Or.inr (Or.inr rfl))
      · simp at hx

theorem word_of_clause {c : Str} (h : ComposerClause c) : Word c := by
  obtain ⟨hr, hat, hsep⟩ := h
  have hspace : ∀ x ∈ c, isSpace x = false := fun x hx => (hsep x hx).1
  have hne : c ≠ [] := by
    rintro rfl
    exact absurd hr (by decide)
  have hwords : words c = [c] := by
    rw [words, splitOnP_none hspace]
    simp [hne]
  have hbare : isBareFlag c = false := by
    cases hb : isBareFlag c with
    | false => rfl
    | true =>
      simp only [isBareFlag, Bool.and_eq_true, List.isEmpty_iff] at hb
      obtain ⟨f, hf, hc⟩ := stripFlag_spec c
      rw [hb.1, List.nil_append] at hc
      rcases hf with rfl | ⟨word, rfl, -⟩
      · exact absurd hc hne
      · rw [hc] at hat
        exact absurd rfl hat
  have hsplit : (splitOnP isTermSeparator c).filter (!·.isEmpty) = [c] := by
    have : ∀ x ∈ c, isTermSeparator x = false := by
      intro x hx
      obtain ⟨h₁, h₂, h₃⟩ := hsep x hx
      simp [isTermSeparator, h₁, h₂, h₃]
    rw [splitOnP_none this]
    simp [hne]
  have hlist : isComparatorBranch c = true := by
    simp only [recognised, Bool.and_eq_true] at hr
    have pipes : splitOr c = [c] := by
      have : ∀ x ∈ c, (x == '|') = false := fun x hx => beq_false_of_ne (hsep x hx).2.2
      rw [splitOr, splitOnP_none this]
      rfl
    simpa [isComparatorList, trim_of_no_space hspace, pipes] using hr.2
  have hint : List.intercalate [' '] [c] = c := List.intercalate_singleton
  simp only [isComparatorBranch, trim_of_no_space hspace, hwords, List.filter_nil, hint,
    hbare, Bool.false_or, hsplit] at hlist
  rw [strictFrom] at hlist
  split at hlist
  · simp at hlist
  dsimp only at hlist
  split at hlist
  · cases hlist
  next known =>
  simp only [Bool.false_and, Bool.false_eq_true, ite_false] at hlist
  split at hlist
  · simp [strictFrom] at hlist
  next =>
  split at hlist
  · cases hlist
  next operand =>
  have hv : isVersionOperand (stripFlag (c.dropWhile isOperatorChar)).1 = true := by
    simpa using operand
  have hop : IsOp (c.takeWhile isOperatorChar) := by
    simp only [Bool.not_or, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true, not_and,
      Bool.not_eq_false, List.contains_iff_mem] at known
    cases ho : (c.takeWhile isOperatorChar).isEmpty with
    | true => exact Or.inl (List.isEmpty_iff.mp ho)
    | false => exact Or.inr (known ho)
  obtain ⟨f, hf, hc⟩ := stripFlag_spec (c.dropWhile isOperatorChar)
  obtain ⟨pre, core, hpc, hp, hcore⟩ := core_of_operand hv
  refine ⟨c.takeWhile isOperatorChar, pre, core, f, ?_, hop, hp, hcore, hf⟩
  rw [List.append_assoc (c.takeWhile isOperatorChar), ← hpc, List.append_assoc, ← hc,
    List.takeWhile_append_dropWhile]

/-! ## The walker on words -/

/-- What one word answers for a version. -/
def evalWord (leaf : Leaf) (version word : Str) : Bool :=
  match stripAffixes word with
  | none => leaf.onWildcard
  | some clause => leaf.clause version clause

theorem dropReferences_none {s : Str} (h : ∀ c ∈ s, c ≠ '#') : dropReferences false s = s := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    have hc : (c == '#') = false := beq_false_of_ne (h c (List.mem_cons_self ..))
    simp [dropReferences, hc, ih fun x hx => h x (List.mem_cons_of_mem _ hx)]

theorem stripReferences_plain {s : Str} (h : ∀ c ∈ s, c ≠ '#') : stripReferences s = s :=
  dropReferences_none h

theorem stripReferences_word {w : Str} (h : Word w) : stripReferences w = w :=
  stripReferences_plain fun c hc => (word_chars h c hc).2.2.2.2

theorem normalizeOps_nospace {s : Str} (h : ∀ c ∈ s, isSpace c = false) (skip : Bool)
    (hfirst : ∀ c, s.head? = some c → skip = true → isSpace c = false) (rest : Str) :
    normalizeOps skip (s ++ rest) =
      s ++ normalizeOps (s.getLast?.elim skip fun c => c == '>' || c == '<' || c == '=') rest := by
  induction s generalizing skip with
  | nil => rfl
  | cons c cs ih =>
    have hc : isSpace c = false := h c (List.mem_cons_self ..)
    have := ih (fun x hx => h x (List.mem_cons_of_mem _ hx)) (c == '>' || c == '<' || c == '=')
      (fun x hx _ => h x (List.mem_cons_of_mem _ (List.mem_of_head? hx)))
    simp only [List.cons_append, normalizeOps, hc, Bool.and_false, Bool.false_eq_true, ite_false,
      this, List.getLast?_cons]
    cases cs.getLast? <;> rfl

/-- Words joined by one separator. -/
def join (sep : Char) (ws : List Str) : Str :=
  List.intercalate [sep] ws

theorem join_one (sep : Char) (w : Str) : join sep [w] = w :=
  List.intercalate_singleton

theorem join_cons (sep : Char) (w w' : Str) (ws : List Str) :
    join sep (w :: w' :: ws) = w ++ sep :: join sep (w' :: ws) := by
  simp [join, List.intercalate_cons_cons]

/-- A non-empty list of words. -/
def Group (ws : List Str) : Prop := ws ≠ [] ∧ ∀ w ∈ ws, Word w

theorem group_tail {w w' : Str} {ws : List Str} (h : Group (w :: w' :: ws)) : Group (w' :: ws) :=
  ⟨by simp, fun x hx => h.2 x (List.mem_cons_of_mem _ hx)⟩

theorem normalizeOps_join {ws : List Str} (h : ∀ w ∈ ws, Word w) :
    normalizeOps false (join ' ' ws) = join ' ' ws := by
  induction ws with
  | nil => rfl
  | cons w ws ih =>
    have hw : Word w := h w (List.mem_cons_self ..)
    have hs : ∀ c ∈ w, isSpace c = false := fun c hc => not_space_plain (word_chars hw c hc)
    have after : (w.getLast?.elim false fun c => c == '>' || c == '<' || c == '=') = false := by
      cases hl : w.getLast? with
      | none => rfl
      | some c => exact word_last hw hl
    cases ws with
    | nil =>
      have := normalizeOps_nospace hs false (by simp) []
      simpa [join_one, normalizeOps] using this
    | cons w' ws' =>
      have tail := ih fun x hx => h x (List.mem_cons_of_mem _ hx)
      have hw' : Word w' := h w' (List.mem_cons_of_mem _ (List.mem_cons_self ..))
      rw [join_cons, normalizeOps_nospace hs false (by simp), after]
      simp only [normalizeOps, Bool.false_and, Bool.false_eq_true, ite_false]
      rw [show (' ' == '>' || ' ' == '<' || ' ' == '=') = false from rfl, tail]

theorem map_comma_id {s : Str} (h : ∀ c ∈ s, c ≠ ',') :
    (s.map fun c => if c == ',' then ' ' else c) = s := by
  conv => rhs; rw [← List.map_id s]
  exact List.map_congr_left fun c hc => by simp [h c hc]

theorem map_comma_join {sep : Char} (hs : sep = ' ' ∨ sep = ',') {ws : List Str}
    (h : ∀ w ∈ ws, Word w) :
    ((join sep ws).map fun c => if c == ',' then ' ' else c) = join ' ' ws := by
  induction ws with
  | nil => rfl
  | cons w ws ih =>
    have hw : (w.map fun c => if c == ',' then ' ' else c) = w :=
      map_comma_id fun c hc => (word_chars (h w (List.mem_cons_self ..)) c hc).2.2.1
    cases ws with
    | nil => rw [join_one, join_one, hw]
    | cons w' ws' =>
      have hsep : (if sep == ',' then ' ' else sep) = ' ' := by rcases hs with rfl | rfl <;> rfl
      rw [join_cons, join_cons, List.map_append, List.map_cons, hw, hsep,
        ih fun x hx => h x (List.mem_cons_of_mem _ hx)]

theorem dropSpacedTerm_false (t : Str) : dropSpacedTerm false t = t := by
  unfold dropSpacedTerm
  split <;> rfl

theorem dropSpacedFrom_token {w : Str} (h : ∀ c ∈ w, isTermSeparator c = false)
    (after : Bool) (token rest : Str) :
    dropSpacedFrom after token (w ++ rest) = dropSpacedFrom after (w.reverse ++ token) rest := by
  induction w generalizing token with
  | nil => rfl
  | cons c cs ih =>
    have hc : isTermSeparator c = false := h c (List.mem_cons_self ..)
    simp only [List.cons_append, dropSpacedFrom, hc, Bool.false_eq_true, ite_false,
      ih (fun x hx => h x (List.mem_cons_of_mem _ hx)), List.reverse_cons, List.append_assoc,
      List.nil_append]

/-- A constraint is no bare operator, so no flag behind it is dropped. -/
theorem word_not_operator {w : Str} (h : Word w) : spacedOperators.contains w = false := by
  obtain ⟨op, pre, core, flag, rfl, -, -, ⟨⟨d, t, e, hd⟩, -⟩, -⟩ := h
  have mem : d ∈ op ++ pre ++ core ++ flag := by simp [e]
  have plain : isOperatorChar d = false := by
    rcases hd with hd | rfl | rfl | rfl
    · have r := digit_range hd
      have ne : ∀ c : Char, c.toNat < 48 ∨ 57 < c.toNat → (d == c) = false := by
        intro c hc
        refine beq_false_of_ne (ne_of_toNat ?_)
        omega
      simp [isOperatorChar, ne '<' (by decide), ne '>' (by decide), ne '=' (by decide),
        ne '~' (by decide), ne '^' (by decide), ne '!' (by decide)]
    · decide
    · decide
    · decide
  rw [Bool.eq_false_iff]
  intro c
  have all : ∀ o ∈ spacedOperators, ∀ x ∈ o, isOperatorChar x = true := by decide
  rw [all _ (List.contains_iff_mem.mp c) d mem] at plain
  cases plain

theorem word_separator_free {w : Str} (h : Word w) : ∀ c ∈ w, isTermSeparator c = false := by
  intro c hc
  have plain := word_chars h c hc
  simp [isTermSeparator, not_space_plain plain, beq_false_of_ne plain.2.2.1,
    beq_false_of_ne plain.2.2.2.1]

theorem dropSpaced_word {w : Str} (h : Word w) : dropSpacedFlags w = w := by
  have := dropSpacedFrom_token (word_separator_free h) false [] []
  rw [List.append_nil] at this
  rw [dropSpacedFlags, this, List.append_nil, dropSpacedFrom, List.reverse_reverse,
    dropSpacedTerm_false]

/-- A word and one separator leave the scan where it started. -/
theorem dropSpacedFrom_word {w : Str} (h : Word w) {c : Char} (hc : isTermSeparator c = true)
    (rest : Str) :
    dropSpacedFrom false [] (w ++ c :: rest) = w ++ c :: dropSpacedFrom false [] rest := by
  have after : afterOperator false w = false := by
    unfold afterOperator
    split
    · rfl
    · exact word_not_operator h
  rw [dropSpacedFrom_token (word_separator_free h), List.append_nil, dropSpacedFrom]
  simp only [hc, ite_true, List.reverse_reverse, dropSpacedTerm_false, after]

theorem dropSpaced_join {ws : List Str} (h : ∀ w ∈ ws, Word w) :
    dropSpacedFlags (join ' ' ws) = join ' ' ws := by
  induction ws with
  | nil => rfl
  | cons w ws ih =>
    have hw : Word w := h w (List.mem_cons_self ..)
    cases ws with
    | nil => rw [join_one, dropSpaced_word hw]
    | cons w' ws' =>
      have tail := ih fun x hx => h x (List.mem_cons_of_mem _ hx)
      rw [dropSpacedFlags] at tail
      rw [join_cons, dropSpacedFlags, dropSpacedFrom_word hw (by decide), tail]

theorem normalizeAnd_join {sep : Char} (hs : sep = ' ' ∨ sep = ',') {ws : List Str}
    (h : ∀ w ∈ ws, Word w) : normalizeAnd (join sep ws) = join ' ' ws := by
  rw [normalizeAnd, map_comma_join hs h, glueOps, dropSpaced_join h, normalizeOps_join h]

theorem words_join {ws : List Str} (h : ∀ w ∈ ws, Word w) : words (join ' ' ws) = ws := by
  induction ws with
  | nil => rfl
  | cons w ws ih =>
    have hw : Word w := h w (List.mem_cons_self ..)
    have hs : ∀ c ∈ w, isSpace c = false := fun c hc => not_space_plain (word_chars hw c hc)
    have hne : w.isEmpty = false := by simp [word_ne_nil hw]
    cases ws with
    | nil => simp [words, join_one, splitOnP_none hs, hne]
    | cons w' ws' =>
      have tail := ih fun x hx => h x (List.mem_cons_of_mem _ hx)
      rw [words] at tail
      rw [join_cons, words, splitOnP_first hs (by decide), List.filter_cons_of_pos (by simp [hne]),
        tail]

def mapHead (f : Str → Str) : List Str → List Str
  | [] => []
  | a :: as => f a :: as

def mapLast {α : Type} (f : α → α) : List α → List α
  | [] => []
  | [a] => [f a]
  | a :: b :: r => a :: mapLast f (b :: r)

theorem mapLast_cons {α : Type} (f : α → α) (a : α) {l : List α} (h : l ≠ []) :
    mapLast f (a :: l) = a :: mapLast f l := by
  cases l with
  | nil => exact absurd rfl h
  | cons b r => rfl

theorem mapLast_length {α : Type} (f : α → α) (l : List α) : (mapLast f l).length = l.length := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    cases l with
    | nil => rfl
    | cons b r => simpa [mapLast] using ih

theorem mapLast_map {α β : Type} {f : α → α} {g : α → β} {l : List α}
    (h : ∀ a ∈ l, g (f a) = g a) : (mapLast f l).map g = l.map g := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    cases l with
    | nil => simp [mapLast, h a (List.mem_cons_self ..)]
    | cons b r =>
      simp only [mapLast, List.map_cons]
      rw [ih fun x hx => h x (List.mem_cons_of_mem _ hx)]
      rfl

theorem mapLast_forall {α : Type} {f : α → α} {P : α → Prop} {l : List α}
    (h : ∀ a ∈ l, P a) (hf : ∀ a, P a → P (f a)) : ∀ a ∈ mapLast f l, P a := by
  induction l with
  | nil => exact h
  | cons a l ih =>
    cases l with
    | nil =>
      intro x hx
      rw [mapLast, List.mem_singleton] at hx
      exact hx ▸ hf a (h a (List.mem_cons_self ..))
    | cons b r =>
      intro x hx
      rw [mapLast] at hx
      rcases List.mem_cons.mp hx with rfl | hx
      · exact h x (List.mem_cons_self ..)
      · exact ih (fun y hy => h y (List.mem_cons_of_mem _ hy)) x hx

theorem stripV_append {a b : Str} (h : a ≠ []) : stripV (a ++ b) = stripV a ++ b := by
  cases a with
  | nil => exact absurd rfl h
  | cons c cs =>
    simp only [List.cons_append, stripV]
    split <;> rfl

/-- A prefix that a stability flag cannot reach across. -/
def Ends (p : Str) : Prop := p = [] ∨ ∃ q s, p = q ++ [s] ∧ (s = ' ' ∨ s = ',')

theorem ends_snoc {p : Str} {s : Char} (h : s = ' ' ∨ s = ',') : Ends (p ++ [s]) :=
  Or.inr ⟨p, s, rfl, h⟩

theorem unflag_prefix_word {p w : Str} (hp : Ends p) (hw : Word w) :
    unflag (p ++ w) = p ++ unflag w := by
  rcases hp with rfl | ⟨q, s, rfl, hs⟩
  · rfl
  obtain ⟨op, pre, core, flag, rfl, ho, hpre, hc, hf⟩ := hw
  rw [unflag_parts ho hpre hc hf]
  rcases hf with rfl | ⟨word, rfl, hword⟩
  · have noat : '@' ∉ op ++ pre ++ core := fun hm => (plain_stemChars ho hpre hc _ hm).2 rfl
    rw [List.append_nil, unflag, List.append_assoc q, List.singleton_append,
      stripFlag_sep hs noat]
  · rw [← List.append_assoc, unflag, stripFlag_flag hword]

theorem unflag_prefix_join {sep : Char} (hs : sep = ' ' ∨ sep = ',') {ws : List Str}
    (h : Group ws) {p : Str} (hp : Ends p) :
    unflag (p ++ join sep ws) = p ++ join sep (mapLast unflag ws) := by
  obtain ⟨hne, hw⟩ := h
  induction ws generalizing p with
  | nil => exact absurd rfl hne
  | cons w ws ih =>
    cases ws with
    | nil =>
      rw [mapLast, join_one, join_one]
      exact unflag_prefix_word hp (hw w (List.mem_cons_self ..))
    | cons w' ws' =>
      have hl : mapLast unflag (w' :: ws') ≠ [] := by
        intro e
        have := congrArg List.length e
        rw [mapLast_length] at this
        simp at this
      obtain ⟨x, xs, hx⟩ := List.exists_cons_of_ne_nil hl
      have eq : p ++ join sep (w :: w' :: ws') = (p ++ w ++ [sep]) ++ join sep (w' :: ws') := by
        simp [join_cons]
      rw [eq, ih (ends_snoc hs) (by simp) fun y hy => hw y (List.mem_cons_of_mem _ hy),
        mapLast_cons unflag w (l := w' :: ws') (by simp), hx, join_cons]
      simp

/-! ## Joined text -/

/-- Characters a joined requirement is made of. -/
def Joined (c : Char) : Prop := Plain c ∨ c = ' ' ∨ c = ',' ∨ c = '|'

/-- A text that starts and ends inside a word. -/
def Framed (s : Str) : Prop :=
  (∀ c ∈ s, Joined c) ∧ (∀ c, s.head? = some c → Plain c) ∧ (∀ c, s.getLast? = some c → Plain c)

theorem framed_word {w : Str} (h : Word w) : Framed w :=
  ⟨fun c hc => Or.inl (word_chars h c hc), fun c hc => word_chars h c (List.mem_of_head? hc),
    fun c hc => word_chars h c (List.mem_of_getLast? hc)⟩

theorem framed_append {a b mid : Str} (ha : Framed a) (hb : Framed b) (hne : a ≠ []) (hne' : b ≠ [])
    (hm : ∀ c ∈ mid, Joined c) : Framed (a ++ mid ++ b) := by
  refine ⟨fun c hc => ?_, fun c hc => ?_, fun c hc => ?_⟩
  · rcases List.mem_append.mp hc with hc | hc
    · rcases List.mem_append.mp hc with hc | hc
      · exact ha.1 c hc
      · exact hm c hc
    · exact hb.1 c hc
  · obtain ⟨x, xs, rfl⟩ := List.exists_cons_of_ne_nil hne
    exact ha.2.1 c hc
  · rw [getLast?_append_ne hne'] at hc
    exact hb.2.2 c hc

theorem framed_join {sep : Char} (hs : sep = ' ' ∨ sep = ',') {ws : List Str} (h : Group ws) :
    Framed (join sep ws) ∧ join sep ws ≠ [] := by
  obtain ⟨hne, hw⟩ := h
  induction ws with
  | nil => exact absurd rfl hne
  | cons w ws ih =>
    have h1 : Word w := hw w (List.mem_cons_self ..)
    cases ws with
    | nil => rw [join_one]; exact ⟨framed_word h1, word_ne_nil h1⟩
    | cons w' ws' =>
      have tail := ih (by simp) fun x hx => hw x (List.mem_cons_of_mem _ hx)
      have eq : join sep (w :: w' :: ws') = w ++ [sep] ++ join sep (w' :: ws') := by
        simp [join_cons]
      rw [eq]
      refine ⟨framed_append (framed_word h1) tail.1 (word_ne_nil h1) tail.2 fun c hc => ?_,
        by simp [word_ne_nil h1]⟩
      rw [List.mem_singleton] at hc
      subst hc
      rcases hs with rfl | rfl
      · exact Or.inr (Or.inl rfl)
      · exact Or.inr (Or.inr (Or.inl rfl))

theorem trim_framed {s : Str} (h : Framed s) : trim s = s :=
  trim_eq_self (fun c hc => not_space_plain (h.2.1 c hc))
    (fun c hc => not_space_plain (h.2.2 c hc))

theorem stripReferences_framed {s : Str} (h : Framed s) : stripReferences s = s := by
  refine stripReferences_plain fun c hc => ?_
  rcases h.1 c hc with h | rfl | rfl | rfl
  · exact h.2.2.2.2
  all_goals decide

/-- A separator keeps a text from being all wildcards. -/
theorem piece_of_mem {p : Char → Bool} {s : Str} {c : Char} (h : c ∈ s) (hc : p c = false) :
    ∃ piece ∈ splitOnP p s, c ∈ piece := by
  induction s with
  | nil => cases h
  | cons a as ih =>
    by_cases ha : p a = true
    · rw [splitOnP_cons_sep ha]
      rcases List.mem_cons.mp h with rfl | h
      · rw [ha] at hc; cases hc
      obtain ⟨piece, hm, hp⟩ := ih h
      exact ⟨piece, List.mem_cons_of_mem _ hm, hp⟩
    · obtain ⟨piece, rest, e⟩ := List.exists_cons_of_ne_nil (splitOnP_ne_nil p as)
      rw [splitOnP_cons_other (Bool.eq_false_iff.mpr ha) e]
      rcases List.mem_cons.mp h with rfl | h
      · exact ⟨_, List.mem_cons_self .., List.mem_cons_self ..⟩
      obtain ⟨q, hm, hq⟩ := ih h
      rw [e] at hm
      rcases List.mem_cons.mp hm with rfl | hm
      · exact ⟨_, List.mem_cons_self .., List.mem_cons_of_mem _ hq⟩
      · exact ⟨q, List.mem_cons_of_mem _ hm, hq⟩

theorem wild_false_of_sep {s : Str} {c : Char} (h : c ∈ s) (hc : c = ' ' ∨ c = ',') :
    wild s = false := by
  have hd : (c == '.') = false := by rcases hc with rfl | rfl <;> rfl
  obtain ⟨piece, hm, hp⟩ := piece_of_mem (p := (· == '.')) h hd
  rw [wild, List.all_eq_false]
  refine ⟨piece, hm, fun hw => ?_⟩
  simp only [Heuristic.isWildcard, Bool.or_eq_true, beq_iff_eq] at hw
  rcases hw with (rfl | rfl) | rfl <;> rw [List.mem_singleton] at hp <;> subst hp <;>
    rcases hc with hc | hc <;> exact absurd hc (by decide)

/-- `strip_branch_affixes` of a framed text with a separator. -/
theorem stripAffixes_joined {s t : Str} (hs : Framed s) (ht : Framed t) (hv : stripV s ≠ [])
    (hu : unflag (stripV s) = t) (ne : t ≠ []) {c : Char} (hc : c ∈ t) (hsep : c = ' ' ∨ c = ',') :
    (stripAffixes s).isSome = true := by
  have h₁ : (stripV s).isEmpty = false := by simp [hv]
  have h₂ : (stripFlag (stripV s)).1 = t := hu
  have h₃ : t.isEmpty = false := by simp [ne]
  have h₄ : (splitOnP (· == '.') t).all Heuristic.isWildcard = false := wild_false_of_sep hc hsep
  have h₅ : Heuristic.isWildcard t = false :=
    Bool.eq_false_iff.mpr fun hw => by
      have := wild_of_isWildcard hw
      rw [wild, h₄] at this
      cases this
  simp only [stripAffixes, trim_framed hs, h₁, Bool.false_eq_true, ite_false, h₂, trim_framed ht,
    h₃, h₄, h₅, Bool.and_false, Bool.or_self]
  split <;> rfl

/-- The words of a requirement, as `strip_branch_affixes` leaves them. -/
def strip (ws : List Str) : List Str := mapLast unflag (mapHead stripV ws)

theorem group_mapHead {ws : List Str} (h : Group ws) : Group (mapHead stripV ws) := by
  obtain ⟨hne, hw⟩ := h
  cases ws with
  | nil => exact absurd rfl hne
  | cons a as =>
    refine ⟨by simp [mapHead], fun x hx => ?_⟩
    rcases List.mem_cons.mp hx with rfl | hx
    · exact stripV_word (hw a (List.mem_cons_self ..))
    · exact hw x (List.mem_cons_of_mem _ hx)

theorem mapLast_ne_nil {α : Type} {f : α → α} {l : List α} (h : l ≠ []) : mapLast f l ≠ [] := by
  intro e
  have := congrArg List.length e
  rw [mapLast_length] at this
  exact h (List.length_eq_zero_iff.mp this)

theorem group_mapLast {ws : List Str} (h : Group ws) : Group (mapLast unflag ws) :=
  ⟨mapLast_ne_nil h.1, mapLast_forall h.2 fun _ => unflag_word⟩

theorem group_strip {ws : List Str} (h : Group ws) : Group (strip ws) :=
  group_mapLast (group_mapHead h)

theorem stripV_join {sep : Char} {ws : List Str} (h : Group ws) :
    stripV (join sep ws) = join sep (mapHead stripV ws) := by
  obtain ⟨hne, hw⟩ := h
  cases ws with
  | nil => exact absurd rfl hne
  | cons a as =>
    cases as with
    | nil => simp [mapHead, join_one]
    | cons b bs =>
      rw [mapHead, join_cons, join_cons,
        stripV_append (word_ne_nil (hw a (List.mem_cons_self ..)))]

theorem stripAffixes_group {sep : Char} (hs : sep = ' ' ∨ sep = ',') {a b : Str} {r : List Str}
    (h : Group (a :: b :: r)) : (stripAffixes (join sep (a :: b :: r))).isSome = true := by
  have h₁ := group_mapHead h
  have h₂ := group_strip h
  have sv := stripV_join (sep := sep) h
  have mem : sep ∈ join sep (strip (a :: b :: r)) := by
    have : strip (a :: b :: r) = stripV a :: mapLast unflag (b :: r) :=
      mapLast_cons unflag (stripV a) (by simp)
    obtain ⟨x, xs, hx⟩ := List.exists_cons_of_ne_nil
      (mapLast_ne_nil (f := unflag) (l := b :: r) (by simp))
    rw [this, hx, join_cons]
    simp
  refine stripAffixes_joined (framed_join hs h).1 (framed_join hs h₂).1 ?_ ?_
    (framed_join hs h₂).2 mem hs
  · rw [sv]
    exact (framed_join hs h₁).2
  · rw [sv]
    exact unflag_prefix_join hs h₁ (p := []) (Or.inl rfl)

/-- The AND half of the walker on two or more words. -/
theorem walkClauses_group (leaf : Leaf) {u : Str} (hu : stripV u = u) {sep : Char}
    (hs : sep = ' ' ∨ sep = ',') {a b : Str} {r : List Str} (h : Group (a :: b :: r)) :
    walkClauses leaf u (join sep (a :: b :: r)) =
      leaf.combineAnd ((a :: b :: r).map (evalWord leaf u)) := by
  have hw := words_join h.2
  have walk : (a :: b :: r).map (walkWord leaf u) = (a :: b :: r).map (evalWord leaf u) :=
    List.map_congr_left fun w hm => by
      rw [walkWord, evalWord, stripReferences_word (h.2 w hm), hu]
      rfl
  have noRange : hyphenRange (join ' ' (a :: b :: r)) = none := by
    have hb : b ≠ ['-'] := word_ne_dash (h.2 b (List.mem_cons_of_mem _ (List.mem_cons_self ..)))
    unfold hyphenRange
    rw [hw]
    split
    · next e =>
      simp only [List.cons.injEq] at e
      exact absurd e.2.1 hb
    · rfl
  rw [walkClauses, normalizeAnd_join hs h.2]
  simp only [noRange, hw, walk]

/-- The walker on one word. -/
theorem walkClauses_word (leaf : Leaf) (u : Str) {w : Str} (h : Word w) :
    walkClauses leaf u w = evalWord leaf u w := by
  have hc := word_chars h
  have hsp : ∀ c ∈ w, isSpace c = false := fun c hm => not_space_plain (hc c hm)
  have hne : w.isEmpty = false := by simp [word_ne_nil h]
  have norm : normalizeAnd w = w := by
    rw [normalizeAnd, map_comma_id fun c hm => (hc c hm).2.2.1, glueOps, dropSpaced_word h]
    have := normalizeOps_nospace hsp false (by simp) []
    simpa [normalizeOps] using this
  have hw : words w = [w] := by
    rw [words, splitOnP_none hsp]
    simp [hne]
  have noRange : hyphenRange w = none := by
    unfold hyphenRange
    rw [hw]
  rw [walkClauses, norm]
  simp only [noRange, hw, evalWord]
  cases stripAffixes w <;> rfl

theorem walk_word (leaf : Leaf) (v : Str) {w : Str} (h : Word w) :
    walk leaf v w = evalWord leaf (stripV v) w := by
  have pipe : w.contains '|' = false := by
    rw [Bool.eq_false_iff]
    exact fun hc => (word_chars h _ (List.contains_iff_mem.mp hc)).2.2.2.1 rfl
  unfold walk
  simp only [stripReferences_word h, pipe, Bool.false_eq_true, ite_false, trim_word h,
    walkClauses_word leaf _ h, evalWord]
  cases stripAffixes w <;> rfl

theorem walkBranch_group (leaf : Leaf) (single : ∀ r, leaf.combineAnd [r] = r) {u : Str}
    (hu : stripV u = u) {sep : Char} (hs : sep = ' ' ∨ sep = ',') {g : List Str} (h : Group g) :
    walkBranch leaf u (join sep g) = leaf.combineAnd (g.map (evalWord leaf u)) := by
  obtain ⟨hne, hw⟩ := h
  match g, hne, hw with
  | [w], _, hw =>
    have h : Word w := hw w (List.mem_singleton_self _)
    rw [join_one, List.map_cons, List.map_nil, single]
    unfold walkBranch
    simp only [stripReferences_word h, trim_word h, hu, walkClauses_word leaf _ h, evalWord]
    cases stripAffixes w <;> rfl
  | a :: b :: r, _, hw =>
    have h : Group (a :: b :: r) := ⟨by simp, hw⟩
    obtain ⟨y, hy⟩ := Option.isSome_iff_exists.mp (stripAffixes_group hs h)
    unfold walkBranch
    simp only [stripReferences_framed (framed_join hs h).1, hy,
      trim_framed (framed_join hs h).1, hu]
    exact walkClauses_group leaf hu hs h

/-! ## Unions -/

/-- AND groups joined by ` || `. -/
def union (gs : List Str) : Str :=
  List.intercalate [' ', '|', '|', ' '] gs

theorem union_one (b : Str) : union [b] = b :=
  List.intercalate_singleton

theorem union_cons (b b' : Str) (r : List Str) :
    union (b :: b' :: r) = b ++ ' ' :: '|' :: '|' :: ' ' :: union (b' :: r) := by
  simp [union, List.intercalate_cons_cons]

theorem framed_union {bs : List Str} (hne : bs ≠ []) (h : ∀ b ∈ bs, Framed b ∧ b ≠ []) :
    Framed (union bs) ∧ union bs ≠ [] := by
  induction bs with
  | nil => exact absurd rfl hne
  | cons b bs ih =>
    have hb := h b (List.mem_cons_self ..)
    cases bs with
    | nil => rw [union_one]; exact hb
    | cons b' r =>
      have tail := ih (by simp) fun x hx => h x (List.mem_cons_of_mem _ hx)
      have eq : union (b :: b' :: r) = b ++ [' ', '|', '|', ' '] ++ union (b' :: r) := by
        simp [union_cons]
      rw [eq]
      refine ⟨framed_append hb.1 tail.1 hb.2 tail.2 fun c hc => ?_, by simp [hb.2]⟩
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
      rcases hc with rfl | rfl | rfl | rfl
      · exact Or.inr (Or.inl rfl)
      · exact Or.inr (Or.inr (Or.inr rfl))
      · exact Or.inr (Or.inr (Or.inr rfl))
      · exact Or.inr (Or.inl rfl)

theorem stripV_union {bs : List Str} (h : ∀ b, bs.head? = some b → b ≠ []) :
    stripV (union bs) = union (mapHead stripV bs) := by
  cases bs with
  | nil => rfl
  | cons a as =>
    cases as with
    | nil => simp [mapHead, union_one]
    | cons b r => rw [mapHead, union_cons, union_cons, stripV_append (h a rfl)]

/-- The groups of a union, as `strip_branch_affixes` leaves them. -/
def mapOuter (f : List Str → List Str) : List (List Str) → List (List Str)
  | [] => []
  | a :: as => f a :: as

theorem unflag_prefix_union {sep : Char} (hs : sep = ' ' ∨ sep = ',') {gs : List (List Str)}
    (hne : gs ≠ []) (h : ∀ g ∈ gs, Group g) {p : Str} (hp : Ends p) :
    unflag (p ++ union (gs.map (join sep))) =
      p ++ union ((mapLast (mapLast unflag) gs).map (join sep)) := by
  induction gs generalizing p with
  | nil => exact absurd rfl hne
  | cons g gs ih =>
    cases gs with
    | nil =>
      simp only [mapLast, List.map_cons, List.map_nil, union_one]
      exact unflag_prefix_join hs (h g (List.mem_cons_self ..)) hp
    | cons g' r =>
      obtain ⟨x, xs, hx⟩ := List.exists_cons_of_ne_nil
        (mapLast_ne_nil (f := mapLast unflag) (l := g' :: r) (by simp))
      have eq : p ++ union ((g :: g' :: r).map (join sep)) =
          (p ++ join sep g ++ [' ', '|', '|'] ++ [' ']) ++ union ((g' :: r).map (join sep)) := by
        simp [union_cons]
      rw [eq, ih (by simp) (fun y hy => h y (List.mem_cons_of_mem _ hy)) (ends_snoc (Or.inl rfl)),
        mapLast_cons (mapLast unflag) g (l := g' :: r) (by simp), hx]
      simp [union_cons]

/-- The pieces between the `|` of a union. -/
def pieces (lead : Str) : List Str → List Str
  | [] => [lead]
  | [b] => [lead ++ b]
  | b :: b' :: r => (lead ++ b ++ [' ']) :: [] :: pieces [' '] (b' :: r)

theorem split_union {bs : List Str} (h : ∀ b ∈ bs, ∀ c ∈ b, c ≠ '|') {lead : Str}
    (hl : ∀ c ∈ lead, c ≠ '|') :
    splitOnP (· == '|') (lead ++ union bs) = pieces lead bs := by
  induction bs generalizing lead with
  | nil =>
    simp only [union, List.intercalate_nil, List.append_nil, pieces]
    exact splitOnP_none fun c hc => beq_false_of_ne (hl c hc)
  | cons b bs ih =>
    have hb := h b (List.mem_cons_self ..)
    have free : ∀ c ∈ lead ++ b, (c == '|') = false := fun c hc => by
      rcases List.mem_append.mp hc with hc | hc
      · exact beq_false_of_ne (hl c hc)
      · exact beq_false_of_ne (hb c hc)
    cases bs with
    | nil =>
      rw [union_one, pieces]
      exact splitOnP_none free
    | cons b' r =>
      have eq : lead ++ union (b :: b' :: r) =
          (lead ++ b ++ [' ']) ++ '|' :: '|' :: ([' '] ++ union (b' :: r)) := by
        simp [union_cons]
      have free' : ∀ c ∈ lead ++ b ++ [' '], (c == '|') = false := fun c hc => by
        rcases List.mem_append.mp hc with hc | hc
        · exact free c hc
        · rw [List.mem_singleton] at hc
          rw [hc]
          rfl
      rw [eq, splitOnP_first free' (by rfl), splitOnP_cons_sep (by rfl),
        ih (fun x hx => h x (List.mem_cons_of_mem _ hx)) (by simp), pieces]

theorem pieces_spec {bs : List Str} (hne : bs ≠ []) (h : ∀ b ∈ bs, Framed b ∧ b ≠ [])
    {lead : Str} (hl : ∀ c ∈ lead, isSpace c = true) :
    ((pieces lead bs).filter (!·.isEmpty)).map trim = bs ∧
      (∃ x r, pieces lead bs = x :: r ∧ x ≠ []) ∧
      ∃ i x, pieces lead bs = i ++ [x] ∧ x ≠ [] := by
  have around : ∀ (ws tail b : Str), (∀ c ∈ ws, isSpace c = true) →
      (∀ c ∈ tail, isSpace c = true) → Framed b → b ≠ [] → trim (ws ++ b ++ tail) = b := by
    intro ws tail b hws htail hb hbne
    have first : trimStart (ws ++ b ++ tail) = b ++ tail := by
      obtain ⟨c, cs, rfl⟩ := List.exists_cons_of_ne_nil hbne
      have hc : isSpace c = false := not_space_plain (hb.2.1 c rfl)
      rw [trimStart, List.append_assoc, List.dropWhile_append_of_pos hws]
      simp [hc]
    have second : trimStart (b ++ tail).reverse = b.reverse := by
      rw [trimStart, List.reverse_append,
        List.dropWhile_append_of_pos fun c hc => htail c (List.mem_reverse.mp hc)]
      cases hr : b.reverse with
      | nil => exact absurd (List.reverse_eq_nil_iff.mp hr) hbne
      | cons c cs =>
        have hc : isSpace c = false := by
          refine not_space_plain (hb.2.2 c ?_)
          rw [← List.head?_reverse, hr]
          rfl
        simp [hc]
    rw [trim, first, second, List.reverse_reverse]
  induction bs generalizing lead with
  | nil => exact absurd rfl hne
  | cons b bs ih =>
    have hb := h b (List.mem_cons_self ..)
    have nonempty : ∀ tail : Str, lead ++ b ++ tail ≠ [] := by simp [hb.2]
    cases bs with
    | nil =>
      have hne' : lead ++ b ≠ [] := by simp [hb.2]
      have t := around lead [] b hl (by simp) hb.1 hb.2
      rw [List.append_nil] at t
      refine ⟨?_, ⟨_, _, rfl, hne'⟩, ⟨[], _, rfl, hne'⟩⟩
      rw [pieces, List.filter_cons_of_pos (by simp [hb.2]), List.filter_nil, List.map_cons,
        List.map_nil, t]
    | cons b' r =>
      have space : ∀ c ∈ [' '], isSpace c = true := by
        intro c hc
        rw [List.mem_singleton] at hc
        rw [hc]
        rfl
      obtain ⟨tm, -, ⟨i, x, hi, hx⟩⟩ :=
        ih (by simp) (fun x hx => h x (List.mem_cons_of_mem _ hx)) (lead := [' ']) space
      have t := around lead [' '] b hl space hb.1 hb.2
      refine ⟨?_, ⟨_, _, rfl, nonempty _⟩,
        ⟨(lead ++ b ++ [' ']) :: [] :: i, x, by rw [pieces, hi]; rfl, hx⟩⟩
      rw [pieces, List.filter_cons_of_pos (by simp [hb.2]), List.filter_cons_of_neg (by simp),
        List.map_cons, t, tm]

theorem splitOr_union {bs : List Str} (hne : bs ≠ []) (h : ∀ b ∈ bs, Framed b ∧ b ≠ [])
    (free : ∀ b ∈ bs, ∀ c ∈ b, c ≠ '|') : (splitOr (union bs)).map trim = bs := by
  obtain ⟨tm, ⟨x, r, hx, hxne⟩, ⟨i, y, hy, hyne⟩⟩ := pieces_spec hne h (lead := []) (by simp)
  have split := split_union free (lead := []) (by simp)
  rw [List.nil_append] at split
  have : splitOr (union bs) = (pieces [] bs).filter (!·.isEmpty) := by
    rw [splitOr, split, hx]
    dsimp only
    have hxp : (!x.isEmpty) = true := by simp [hxne]
    rw [List.filter_cons_of_pos (p := fun s : Str => !s.isEmpty) hxp]
    rw [hx] at hy
    cases i with
    | nil =>
      simp only [List.nil_append, List.cons.injEq] at hy
      rw [hy.2]
      rfl
    | cons a i' =>
      simp only [List.cons_append, List.cons.injEq] at hy
      have hyp : (!y.isEmpty) = true := by simp [hyne]
      rw [hy.2, List.dropLast_concat, List.getLast?_concat, List.filter_append,
        List.filter_cons_of_pos (p := fun s : Str => !s.isEmpty) hyp]
      rfl
  rw [this, tm]

theorem join_no_pipe {sep : Char} (hs : sep = ' ' ∨ sep = ',') {ws : List Str}
    (h : ∀ w ∈ ws, Word w) : ∀ c ∈ join sep ws, c ≠ '|' := by
  induction ws with
  | nil => simp [join, List.intercalate_nil]
  | cons w ws ih =>
    have hw : ∀ c ∈ w, c ≠ '|' := fun c hc =>
      (word_chars (h w (List.mem_cons_self ..)) c hc).2.2.2.1
    cases ws with
    | nil => rwa [join_one]
    | cons w' r =>
      intro c hc
      rw [join_cons] at hc
      rcases List.mem_append.mp hc with hc | hc
      · exact hw c hc
      rcases List.mem_cons.mp hc with rfl | hc
      · rcases hs with rfl | rfl <;> decide
      · exact ih (fun x hx => h x (List.mem_cons_of_mem _ hx)) c hc

/-- The walker over AND groups joined by ` || `. -/
theorem walk_union (leaf : Leaf) (single : ∀ r, leaf.combineAnd [r] = r) {v : Str}
    (hv : stripV (stripV v) = stripV v) {sep : Char} (hs : sep = ' ' ∨ sep = ',')
    {gs : List (List Str)} (hne : gs ≠ []) (h : ∀ g ∈ gs, Group g) :
    walk leaf v (union (gs.map (join sep))) =
      gs.any fun g => leaf.combineAnd (g.map (evalWord leaf (stripV v))) := by
  match gs, hne, h with
  | [g], _, h =>
    have hg : Group g := h g (List.mem_singleton_self _)
    rw [List.map_cons, List.map_nil, union_one, List.any_cons, List.any_nil, Bool.or_false,
      ← walkBranch_group leaf single hv hs hg]
    have pipe : (join sep g).contains '|' = false := by
      rw [Bool.eq_false_iff]
      exact fun hc => join_no_pipe hs hg.2 _ (List.contains_iff_mem.mp hc) rfl
    unfold walk walkBranch
    simp only [stripReferences_framed (framed_join hs hg).1, pipe, Bool.false_eq_true,
      ite_false, hv]
  | g :: g' :: r, _, h =>
    have framed : ∀ b ∈ (g :: g' :: r).map (join sep), Framed b ∧ b ≠ [] := by
      intro b hb
      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hb
      exact framed_join hs (h x hx)
    have pipe : (union ((g :: g' :: r).map (join sep))).contains '|' = true := by
      rw [List.contains_iff_mem, List.map_cons, List.map_cons, union_cons]
      simp
    have branches := splitOr_union (bs := (g :: g' :: r).map (join sep)) (by simp) framed
      fun b hb => by
        obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hb
        exact join_no_pipe hs (h y hy).2
    have noBlank : hasBlankBranch (splitOr (union ((g :: g' :: r).map (join sep)))) = false := by
      rw [hasBlankBranch, List.any_eq_false]
      intro b hb
      have : trim b ∈ (g :: g' :: r).map (join sep) := by
        have m := List.mem_map_of_mem (f := trim) hb
        rwa [branches] at m
      simp [(framed _ this).2]
    unfold walk
    simp only [stripReferences_framed (framed_union (by simp) framed).1, pipe, ite_true, noBlank,
      Bool.not_false, Bool.true_and]
    have any : ∀ l : List Str,
        (l.any fun b => walkBranch leaf (stripV v) (trim b)) =
          (l.map trim).any (walkBranch leaf (stripV v)) := fun l => by
      induction l with
      | nil => simp only [List.map_nil, List.any_nil]
      | cons a l ih => simp only [List.map_cons, List.any_cons, ih]
    have groups : ∀ l : List (List Str), (∀ x ∈ l, Group x) →
        (l.map (join sep)).any (walkBranch leaf (stripV v)) =
          l.any fun x => leaf.combineAnd (x.map (evalWord leaf (stripV v))) := by
      intro l hl
      induction l with
      | nil => simp only [List.map_nil, List.any_nil]
      | cons a l ih =>
        simp only [List.map_cons, List.any_cons,
          walkBranch_group leaf single hv hs (hl a (List.mem_cons_self ..)),
          ih fun x hx => hl x (List.mem_cons_of_mem _ hx)]
    rw [any, branches, groups _ h]

/-! ## Releases -/

/-- A digit string. -/
def Num (s : Str) : Prop := isNumeric s = true

theorem num_of_component {s : Str} (h : IsComposerNumber s) : Num s :=
  h

theorem num_digits {s : Str} (h : Num s) : s ≠ [] ∧ ∀ c ∈ s, c.isDigit = true := by
  have := h
  unfold Num at this
  simp only [isNumeric, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true] at this
  refine ⟨fun e => ?_, List.all_eq_true.mp this.2⟩
  rw [e] at this
  exact absurd this.1 (by decide)

theorem parse_num {s : Str} (h : Num s) : parseNumber s = some (natOf s) := by
  unfold Num at h
  simp [parseNumber, h]

theorem not_wildcard_num {s : Str} (h : Num s) : Heuristic.isWildcard s = false := by
  rw [Bool.eq_false_iff]
  intro w
  simp only [Heuristic.isWildcard, Bool.or_eq_true, beq_iff_eq] at w
  have digits := (num_digits h).2
  rcases w with (rfl | rfl) | rfl <;>
    exact absurd (digits _ (List.mem_singleton_self _)) (by decide)

/-- `~` on a release. -/


theorem digit_ne_dot {c : Char} (h : c.isDigit = true) : (c == '.') = false :=
  beq_false_of_ne fun e => by
    rw [e] at h
    exact absurd h (by decide)

theorem release_one (a : Str) : composerRelease [a] = a :=
  List.intercalate_singleton

theorem release_cons (a b : Str) (r : List Str) :
    composerRelease (a :: b :: r) = a ++ '.' :: composerRelease (b :: r) := by
  simp [composerRelease, List.intercalate_cons_cons]

/-- Numeric components. -/
def Release (cs : List Str) : Prop := cs ≠ [] ∧ ∀ c ∈ cs, Num c

theorem release_of {cs : List Str} (h : IsComposerRelease cs) : Release cs :=
  ⟨h.1, fun c hc => num_of_component (h.2 c hc)⟩

theorem release_mem {cs : List Str} (h : ∀ c ∈ cs, Num c) :
    ∀ x ∈ composerRelease cs, x.isDigit = true ∨ x = '.' := by
  induction cs with
  | nil => simp [composerRelease, List.intercalate_nil]
  | cons a l ih =>
    have ha := (num_digits (h a (List.mem_cons_self ..))).2
    cases l with
    | nil => rw [release_one]; exact fun x hx => Or.inl (ha x hx)
    | cons b r =>
      intro x hx
      rw [release_cons] at hx
      rcases List.mem_append.mp hx with hx | hx
      · exact Or.inl (ha x hx)
      rcases List.mem_cons.mp hx with rfl | hx
      · exact Or.inr rfl
      · exact ih (fun y hy => h y (List.mem_cons_of_mem _ hy)) x hx

theorem release_head {cs : List Str} (h : Release cs) :
    ∃ d t, composerRelease cs = d :: t ∧ d.isDigit = true := by
  obtain ⟨a, l, rfl⟩ := List.exists_cons_of_ne_nil h.1
  have ha := num_digits (h.2 a (List.mem_cons_self ..))
  obtain ⟨d, t, e⟩ := List.exists_cons_of_ne_nil ha.1
  have hd : d.isDigit = true := ha.2 d (by rw [e]; exact List.mem_cons_self ..)
  cases l with
  | nil => exact ⟨d, t, by rw [release_one, e], hd⟩
  | cons b r => exact ⟨d, t ++ '.' :: composerRelease (b :: r), by rw [release_cons, e]; rfl, hd⟩

theorem release_split {cs : List Str} (h : Release cs) :
    splitOnP (· == '.') (composerRelease cs) = cs := by
  obtain ⟨hne, hc⟩ := h
  induction cs with
  | nil => exact absurd rfl hne
  | cons a l ih =>
    have free : ∀ x ∈ a, (x == '.') = false := fun x hx =>
      digit_ne_dot ((num_digits (hc a (List.mem_cons_self ..))).2 x hx)
    cases l with
    | nil => rw [release_one]; exact splitOnP_none free
    | cons b r =>
      rw [release_cons, splitOnP_first free (by rfl),
        ih (by simp) fun y hy => hc y (List.mem_cons_of_mem _ hy)]

theorem release_core {cs : List Str} (h : Release cs) : IsCore (composerRelease cs) := by
  obtain ⟨d, t, e, hd⟩ := release_head h
  refine ⟨⟨d, t, e, Or.inl hd⟩, fun x hx => ?_⟩
  rcases release_mem h.2 x hx with h | rfl
  · simp [isTok, Char.isAlphanum, h]
  · rfl

theorem release_stripV {cs : List Str} (h : Release cs) (rest : Str) :
    stripV (composerRelease cs ++ rest) = composerRelease cs ++ rest :=
  stripV_core (release_core h)

theorem release_stripV' {cs : List Str} (h : Release cs) :
    stripV (composerRelease cs) = composerRelease cs := by
  simpa using release_stripV h []

theorem takeWhile_boundary {p : Char → Bool} {a b : Str} (ha : ∀ x ∈ a, p x = true)
    (hb : ∀ x, b.head? = some x → p x = false) :
    (a ++ b).takeWhile p = a ∧ (a ++ b).dropWhile p = b := by
  rw [List.takeWhile_append_of_pos ha, List.dropWhile_append_of_pos ha]
  cases b with
  | nil => simp
  | cons c cs => simp [hb c rfl]

theorem release_coreChars {cs : List Str} (h : Release cs) :
    ∀ x ∈ composerRelease cs, isCoreChar x = true ∧ (x != '+') = true := by
  intro x hx
  rcases release_mem h.2 x hx with h | rfl
  · refine ⟨by simp [isCoreChar, h], bne_iff_ne.mpr fun e => ?_⟩
    rw [e] at h
    exact absurd h (by decide)
  · exact ⟨rfl, rfl⟩

theorem splitCore_release {cs : List Str} (h : Release cs) :
    splitCore (composerRelease cs) = (composerRelease cs, none) := by
  have chars := release_coreChars h
  have plus : (composerRelease cs).takeWhile (· != '+') = composerRelease cs :=
    takeWhile_all fun x hx => (chars x hx).2
  have core : (composerRelease cs).takeWhile isCoreChar = composerRelease cs :=
    takeWhile_all fun x hx => (chars x hx).1
  have rest : (composerRelease cs).dropWhile isCoreChar = [] := by
    have := (takeWhile_boundary (p := isCoreChar) (b := []) (fun x hx => (chars x hx).1)
      (by simp)).2
    simpa using this
  simp [splitCore, plus, core, rest]

theorem splitCore_release_dev {cs : List Str} (h : Release cs) :
    splitCore (composerRelease cs ++ ['-', 'd', 'e', 'v']) =
      (composerRelease cs, some ['d', 'e', 'v']) := by
  have chars := release_coreChars h
  have plus : (composerRelease cs ++ ['-', 'd', 'e', 'v']).takeWhile (· != '+') =
      composerRelease cs ++ ['-', 'd', 'e', 'v'] := by
    refine takeWhile_all fun x hx => ?_
    rcases List.mem_append.mp hx with hx | hx
    · exact (chars x hx).2
    · exact List.all_eq_true.mp (show ['-', 'd', 'e', 'v'].all (· != '+') = true by decide) x hx
  obtain ⟨core, rest⟩ := takeWhile_boundary (p := isCoreChar) (b := ['-', 'd', 'e', 'v'])
    (fun x hx => (chars x hx).1) (by
      intro x hx
      cases hx
      rfl)
  unfold splitCore
  dsimp only
  rw [plus, core, rest]
  rfl

/-- A digit leads, so the text is no named branch. -/
theorem branch_digit {s : Str} (h : s.head?.any Char.isDigit = true) : branchName s = none := by
  unfold branchName
  simp [h]

theorem branch_none_iff (s : Str) : branchName s = none ↔ s.head?.any Char.isDigit = true := by
  unfold branchName
  cases s.head?.any Char.isDigit <;> simp

theorem branch_release {cs : List Str} (h : Release cs) (rest : Str) :
    branchName (composerRelease cs ++ rest) = none := by
  obtain ⟨d, t, e, hd⟩ := release_head h
  exact branch_digit (by simp [e, hd])

theorem stripDev_last {s : Str} {c : Char} (h : c.toLower ≠ 'v') : stripDev (s ++ [c]) = none := by
  unfold stripDev
  rw [List.reverse_append, List.reverse_singleton, List.singleton_append]
  split
  · next e =>
    simp only [List.cons.injEq] at e
    obtain ⟨rfl, -⟩ := e
    simp [beq_false_of_ne h]
  · rfl

theorem digit_lower {c : Char} (h : c.isDigit = true) : c.toLower ≠ 'v' := by
  have r := digit_range h
  have same : c.toLower = c := by
    unfold Char.toLower
    rw [dite_eq_right]
    intro u
    have := u.1
    simp only [UInt32.le_iff_toNat_le] at this
    have : 65 ≤ c.toNat := by simpa using this
    omega
  rw [same]
  intro e
  rw [e] at h
  exact absurd h (by decide)

theorem release_last {cs : List Str} (h : Release cs) :
    ∃ t d, composerRelease cs = t ++ [d] ∧ d.isDigit = true := by
  obtain ⟨hne, hc⟩ := h
  induction cs with
  | nil => exact absurd rfl hne
  | cons a l ih =>
    cases l with
    | nil =>
      have ha := num_digits (hc a (List.mem_cons_self ..))
      refine ⟨a.dropLast, a.getLast ha.1, ?_, ha.2 _ (List.getLast_mem ha.1)⟩
      rw [release_one, List.dropLast_concat_getLast]
    | cons b r =>
      obtain ⟨t, d, e, hd⟩ := ih (by simp) fun y hy => hc y (List.mem_cons_of_mem _ hy)
      exact ⟨a ++ '.' :: t, d, by rw [release_cons, e]; simp, hd⟩

theorem strip_build_release {cs : List Str} (h : Release cs) {rest : Str}
    (plus : ∀ c ∈ rest, (c != '+') = true) :
    stripBuild (composerRelease cs ++ rest) = composerRelease cs ++ rest := by
  refine takeWhile_all fun x hx => ?_
  rcases List.mem_append.mp hx with hx | hx
  · exact (release_coreChars h x hx).2
  · exact plus x hx

theorem series_release {cs : List Str} (h : Release cs) :
    seriesKey (composerRelease cs) = none := by
  unfold seriesKey
  have b : stripBuild (composerRelease cs) = composerRelease cs := by
    simpa using strip_build_release h (rest := []) (by simp)
  obtain ⟨t, d, e, hd⟩ := release_last h
  rw [b, e, stripDev_last (digit_lower hd)]
  rfl

theorem series_release_dev {cs : List Str} (h : Release cs) :
    seriesKey (composerRelease cs ++ ['-', 'd', 'e', 'v']) = none := by
  unfold seriesKey
  have b := strip_build_release h (rest := ['-', 'd', 'e', 'v']) (by decide)
  have dev : stripDev (composerRelease cs ++ ['-', 'd', 'e', 'v']) =
      some (composerRelease cs) := by
    unfold stripDev
    rw [List.reverse_append, show ['-', 'd', 'e', 'v'].reverse = ['v', 'e', 'd', '-'] from rfl]
    simp [show 'd'.toLower = 'd' from by decide, show 'e'.toLower = 'e' from by decide,
      show 'v'.toLower = 'v' from by decide]
  have plain : cs.any Heuristic.isWildcard = false := by
    rw [List.any_eq_false]
    intro c hc
    simp [not_wildcard_num (h.2 c hc)]
  rw [b, dev]
  simp only [Option.bind_some, release_split h, plain, Bool.not_false, Bool.or_true, ite_true]

theorem key_release {cs : List Str} (h : Release cs) :
    versionKey (composerRelease cs) = ⟨cs.map natOf, [.close]⟩ := by
  unfold versionKey releaseKey
  rw [series_release h, splitCore_release h]
  simp only [Option.getD_none, Option.map_none, release_split h]

theorem key_release_dev {cs : List Str} (h : Release cs) :
    versionKey (composerRelease cs ++ ['-', 'd', 'e', 'v']) = ⟨cs.map natOf, [.dev, .close]⟩ := by
  unfold versionKey releaseKey
  rw [series_release_dev h, splitCore_release_dev h]
  have q : qualifier ['d', 'e', 'v'] = [.dev, .close] := by decide
  simp only [Option.getD_none, Option.map_some, Option.getD_some, q, release_split h]

theorem num_toDigits (n : Nat) :
    Num (Nat.toDigits 10 n) ∧ natOf (Nat.toDigits 10 n) = n := by
  have value : natOf (Nat.toDigits 10 n) = n := by
    have := Nat.ofDigitChars_ten_toDigits (n := n)
    rw [Nat.ofDigitChars_eq_foldl] at this
    exact this
  refine ⟨?_, value⟩
  unfold Num
  rw [isNumeric, Bool.and_eq_true]
  refine ⟨by simp [Nat.toDigits_ne_nil], List.all_eq_true.mpr fun c hc => ?_⟩
  exact Nat.isDigit_of_mem_toDigits (by omega) (by omega) hc

/-- The text of numeric segments is a release. -/
theorem join_release {nums : List Nat} (ne : nums ≠ []) :
    Release (nums.map (Nat.toDigits 10)) ∧ (nums.map (Nat.toDigits 10)).map natOf = nums ∧
      joinSegments nums = composerRelease (nums.map (Nat.toDigits 10)) := by
  refine ⟨⟨by simpa using ne, fun c hc => ?_⟩, ?_, rfl⟩
  · obtain ⟨n, -, rfl⟩ := List.mem_map.mp hc
    exact (num_toDigits n).1
  · rw [List.map_map]
    conv => rhs; rw [← List.map_id nums]
    exact List.map_congr_left fun n _ => (num_toDigits n).2

theorem key_join_dev {nums : List Nat} (ne : nums ≠ []) :
    versionKey (joinSegments nums ++ ['-', 'd', 'e', 'v']) = ⟨nums, [.dev, .close]⟩ := by
  obtain ⟨r, back, e⟩ := join_release ne
  rw [e, key_release_dev r, back]

theorem branch_join_dev {nums : List Nat} (ne : nums ≠ []) :
    branchName (joinSegments nums ++ ['-', 'd', 'e', 'v']) = none := by
  obtain ⟨r, -, e⟩ := join_release ne
  rw [e]
  exact branch_release r _

/-- The suffix that `split_composer_core_and_suffix` returns. -/
theorem suffix_facts {b core sfx : Str} (h : splitCore b = (core, some sfx)) :
    sfx ≠ [] ∧ (∀ c ∈ sfx, (c != '+') = true) ∧
      ∀ c, sfx.head? = some c → isQualifierSeparator c = false := by
  unfold splitCore at h
  dsimp only at h
  have e := (Prod.mk.inj h).2
  split at e
  · cases e
  next ne =>
  cases e
  refine ⟨fun c => ne (by rw [c]; rfl), fun c hc => ?_, fun c hc => ?_⟩
  · exact List.all_eq_true.mp (List.all_takeWhile (p := (· != '+'))) c
      ((List.dropWhile_sublist _).subset ((List.dropWhile_sublist _).subset hc))
  · have := List.head?_dropWhile_not isQualifierSeparator
      ((b.takeWhile (· != '+')).dropWhile isCoreChar)
    rw [hc] at this
    simpa using this

theorem splitCore_release_suffix {cs : List Str} (h : Release cs) {sfx : Str} (ne : sfx ≠ [])
    (plus : ∀ c ∈ sfx, (c != '+') = true)
    (head : ∀ c, sfx.head? = some c → isQualifierSeparator c = false) :
    splitCore (composerRelease cs ++ '-' :: sfx) = (composerRelease cs, some sfx) := by
  have chars := release_coreChars h
  have whole : (composerRelease cs ++ '-' :: sfx).takeWhile (· != '+') =
      composerRelease cs ++ '-' :: sfx := by
    refine takeWhile_all fun x hx => ?_
    rcases List.mem_append.mp hx with hx | hx
    · exact (chars x hx).2
    rcases List.mem_cons.mp hx with rfl | hx
    · decide
    · exact plus x hx
  obtain ⟨core, rest⟩ := takeWhile_boundary (p := isCoreChar) (b := '-' :: sfx)
    (fun x hx => (chars x hx).1) (by
      intro x hx
      cases hx
      rfl)
  have sep : ('-' :: sfx).dropWhile isQualifierSeparator = sfx := by
    rw [List.dropWhile_cons_of_pos (by decide)]
    cases sfx with
    | nil => rfl
    | cons c cs' => simp [head c rfl]
  have nonempty : sfx.isEmpty = false := by simp [ne]
  unfold splitCore
  dsimp only
  rw [whole, core, rest, sep, nonempty]
  rfl

/-- `>=` and `<` compare with `composerDevBound`. -/
theorem devForm_eq (a : Str) : devForm a = composerDevBound a := by
  unfold devForm composerDevBound
  generalize splitCore a = p
  obtain ⟨core, suffix⟩ := p
  cases suffix with
  | none => cases core <;> simp
  | some s => simp

/-! ## One clause -/

theorem join_split (s : Str) : List.intercalate ['.'] (splitOnP (· == '.') s) = s := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    obtain ⟨piece, rest, e⟩ := List.exists_cons_of_ne_nil (splitOnP_ne_nil (· == '.') cs)
    rw [e] at ih
    cases hc : c == '.' with
    | true =>
      rw [splitOnP_cons_sep (p := (· == '.')) hc, e, List.intercalate_cons_cons, ih,
        beq_iff_eq.mp hc]
      rfl
    | false =>
      rw [splitOnP_cons_other (p := (· == '.')) hc e]
      cases rest with
      | nil =>
        rw [List.intercalate_singleton] at ih ⊢
        rw [ih]
      | cons q r =>
        rw [List.intercalate_cons_cons] at ih ⊢
        rw [← ih]
        rfl

theorem mem_split {p : Char → Bool} {s piece : Str} (h : piece ∈ splitOnP p s) :
    ∀ c ∈ piece, c ∈ s := by
  induction s generalizing piece with
  | nil =>
    rw [splitOnP, List.mem_singleton] at h
    simp [h]
  | cons a as ih =>
    by_cases ha : p a = true
    · rw [splitOnP_cons_sep ha] at h
      rcases List.mem_cons.mp h with rfl | h
      · simp
      · exact fun c hc => List.mem_cons_of_mem _ (ih h c hc)
    · obtain ⟨q, rest, e⟩ := List.exists_cons_of_ne_nil (splitOnP_ne_nil p as)
      rw [splitOnP_cons_other (Bool.eq_false_iff.mpr ha) e] at h
      intro c hc
      rcases List.mem_cons.mp h with rfl | h
      · rcases List.mem_cons.mp hc with rfl | hc
        · exact List.mem_cons_self ..
        · exact List.mem_cons_of_mem _ (ih (by rw [e]; exact List.mem_cons_self ..) c hc)
      · exact List.mem_cons_of_mem _ (ih (by rw [e]; exact List.mem_cons_of_mem _ h) c hc)

theorem mapM_congr {α β : Type} {f g : α → Option β} {l : List α} (h : ∀ a ∈ l, f a = g a) :
    l.mapM f = l.mapM g := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    rw [List.mapM_cons, List.mapM_cons, h a (List.mem_cons_self ..),
      ih fun x hx => h x (List.mem_cons_of_mem _ hx)]

theorem mapM_ne_nil {α β : Type} {f : α → Option β} {l : List α} {r : List β}
    (h : l.mapM f = some r) (hl : l ≠ []) : r ≠ [] := by
  cases l with
  | nil => exact absurd rfl hl
  | cons a l =>
    rw [List.mapM_cons] at h
    cases hfa : f a with
    | none => simp [hfa] at h
    | some b =>
      cases hrest : l.mapM f with
      | none => simp [hfa, hrest] at h
      | some bs =>
        simp [hfa, hrest] at h
        rw [← h]
        simp

theorem padCmp_zeros (p a : List Nat) (n : Nat) :
    padCmp compare 0 p (a ++ List.replicate n 0) = padCmp compare 0 p a := by
  have left : ∀ n, padLeft compare 0 (List.replicate n (0 : Nat)) = .eq := by
    intro n
    induction n with
    | zero => rfl
    | succ n ih => rw [List.replicate_succ, padLeft, ih]; rfl
  have right : ∀ (p : List Nat) n,
      padCmp compare 0 p (List.replicate n 0) = padRight compare 0 p := by
    intro p
    induction p with
    | nil =>
      intro n
      rw [padCmp_nil_left, left]
      rfl
    | cons x xs ih =>
      intro n
      cases n with
      | zero => rw [List.replicate_zero, padCmp_nil_right]
      | succ n => rw [List.replicate_succ, padCmp, ih, padRight]
  induction a generalizing p with
  | nil => rw [List.nil_append, right, padCmp_nil_right]
  | cons y ys ih =>
    cases p with
    | nil =>
      have := ih []
      rw [padCmp_nil_left, padCmp_nil_left] at this
      rw [padCmp_nil_left, padCmp_nil_left, List.cons_append, padLeft, this, padLeft]
    | cons x xs => rw [List.cons_append, padCmp, padCmp, ih]

theorem cmpKey_zeros (k : Key) (a : List Nat) (n : Nat) (q : List Part) :
    cmpKey k ⟨a ++ List.replicate n 0, q⟩ = cmpKey k ⟨a, q⟩ := by
  simp only [cmpKey, padCmp_zeros]

theorem caret_ceiling {nums : List Nat} (h : nums ≠ []) :
    ∃ init x, nums.take (lockLength nums) = init ++ [x] ∧
      composerCaretCeiling nums = init ++ [x + 1] ∧ ∀ n ∈ init, n = 0 := by
  match nums, h with
  | [a], _ => exact ⟨[], a, rfl, rfl, by simp⟩
  | [a, b], _ =>
    by_cases ha : a = 0
    · subst ha
      refine ⟨[0], b, ?_, rfl, by simp⟩
      by_cases hb : b = 0 <;> simp [lockLength, hb]
    · exact ⟨[], a, by simp [lockLength, ha], by simp [composerCaretCeiling, ha], by simp⟩
  | a :: b :: c :: r, _ =>
    by_cases ha : a = 0
    · subst ha
      by_cases hb : b = 0
      · subst hb
        exact ⟨[0, 0], c, by simp [lockLength], by simp [composerCaretCeiling], by simp⟩
      · exact ⟨[0], b, by simp [lockLength, hb], by simp [composerCaretCeiling, hb], by simp⟩
    · exact ⟨[], a, by simp [lockLength, ha], by simp [composerCaretCeiling, ha], by simp⟩

theorem incrementLast_snoc (init : List Nat) (x : Nat) :
    incrementLast (init ++ [x]) = some (init ++ [x + 1]) := by
  simp [incrementLast]

/-- `>=`, `<`, `<=` and `>` admit only an ordered pair, `=` and `!=` also read branch names. -/
theorem admits_ge (r : Relation) : Op.ge.admits r = true ↔ ComposerOrdered r (· ≠ .lt) := by
  cases r <;> simp [Op.admits, Op.meets, ComposerOrdered]

theorem admits_le (r : Relation) : Op.le.admits r = true ↔ ComposerOrdered r (· ≠ .gt) := by
  cases r <;> simp [Op.admits, Op.meets, ComposerOrdered]

theorem admits_gt (r : Relation) : Op.gt.admits r = true ↔ ComposerOrdered r (· = .gt) := by
  cases r <;> simp [Op.admits, Op.meets, ComposerOrdered]

theorem admits_lt (r : Relation) : Op.lt.admits r = true ↔ ComposerOrdered r (· = .lt) := by
  cases r <;> simp [Op.admits, Op.meets, ComposerOrdered]

theorem admits_eq (r : Relation) : Op.eq.admits r = true ↔ ComposerSame r := by
  cases r <;> simp [Op.admits, Op.meets, ComposerSame]

theorem admits_ne (r : Relation) : Op.ne.admits r = true ↔ ¬ComposerSame r := by
  cases r <;> simp [Op.admits, Op.meets, ComposerSame]

/-- The range a segment list and a lower edge open. -/
theorem contains_iff {floor : Str} (hf : branchName floor = none) {ceiling : List Nat}
    (ne : ceiling ≠ []) (x : Str) :
    SegmentRange.contains ⟨floor, joinSegments ceiling ++ ['-', 'd', 'e', 'v']⟩ x = true ↔
      x.head?.any Char.isDigit = true ∧ cmpKey (versionKey x) (versionKey floor) ≠ .lt ∧
        cmpKey (versionKey x) ⟨ceiling, [.dev, .close]⟩ = .lt := by
  unfold SegmentRange.contains relate
  rw [hf, branch_join_dev ne, key_join_dev ne]
  cases h : x.head?.any Char.isDigit with
  | true =>
    rw [branch_digit h]
    simp [Op.admits, Op.meets]
  | false =>
    have : branchName x = some (stripDevPrefix x) := by simp [branchName, h]
    rw [this]
    simp [Op.admits]

theorem lock_le {nums : List Nat} (h : nums ≠ []) : lockLength nums ≤ nums.length := by
  match nums, h with
  | [_], _ => simp [lockLength]
  | [a, b], _ =>
    unfold lockLength
    repeat' split
    all_goals simp_all
  | a :: b :: c :: r, _ =>
    unfold lockLength
    repeat' split
    all_goals simp

theorem operand_eq (b : Str) :
    rangeOperand b = (composerOperand b).map fun o => ⟨o.1, o.2.1, o.2.2⟩ := by
  unfold rangeOperand composerOperand
  cases branchSeries b with
  | some series =>
    change _ = ((numericSegments series).map _).map _
    simp only [Option.map_map]
    rfl
  | none =>
    dsimp only
    generalize splitCore b = parts
    obtain ⟨core, suffix⟩ := parts
    change _ = ((numericSegments core).map _).map _
    simp only [Option.map_map]
    refine Option.map_congr fun nums _ => ?_
    cases suffix with
    | some _ => rfl
    | none => simp [operandFloor]

theorem numbers_head {s : Str} {nums : List Nat} (h : numericSegments s = some nums)
    (rest : Str) : branchName (s ++ rest) = none := by
  have first : s.head?.any Char.isDigit = true := by
    unfold numericSegments at h
    cases s with
    | nil =>
      have : [([] : Str)].mapM parseNumber = none := by decide
      rw [show splitOnP (· == '.') ([] : Str) = [[]] from rfl, this] at h
      cases h
    | cons c cs =>
      cases hc : c == '.' with
      | true =>
        rw [splitOnP_cons_sep (p := (· == '.')) hc, List.mapM_cons] at h
        have : parseNumber [] = none := by decide
        simp [this] at h
      | false =>
        obtain ⟨piece, more, e⟩ := List.exists_cons_of_ne_nil (splitOnP_ne_nil (· == '.') cs)
        rw [splitOnP_cons_other (p := (· == '.')) hc e, List.mapM_cons] at h
        cases hp : parseNumber (c :: piece) with
        | none => simp [hp] at h
        | some n =>
          unfold parseNumber at hp
          split at hp
          · next numeric =>
            simp only [isNumeric, Bool.and_eq_true, List.all_cons] at numeric
            simpa using numeric.2.1
          · cases hp
  refine branch_digit ?_
  cases s with
  | nil => simp at first
  | cons c cs => simpa using first

theorem split_prefix (b : Str) : (splitCore b).1 <+: b := by
  unfold splitCore
  exact (List.takeWhile_prefix _).trans (List.takeWhile_prefix _)

theorem stripDev_prefix {version head : Str} (h : stripDev version = some head) :
    head <+: version := by
  unfold stripDev at h
  split at h
  · next v e d rest hr =>
    have back : version = rest.reverse ++ [d, e, v] := by
      rw [← List.reverse_reverse version, hr]
      simp
    split at h
    · split at h
      · next c more =>
        split at h <;> cases h
        · exact ⟨c :: [d, e, v], by rw [back]; simp⟩
        · exact ⟨[d, e, v], by rw [back]⟩
      · cases h
        exact List.nil_prefix
    · cases h
  · cases h

/-- The lower edge of an operand is digit-led, and its segments cover its numbers. -/
theorem operand_shape {b : Str} {nums : List Nat} {segments : Nat} {floor : Str}
    (h : composerOperand b = some (nums, segments, floor)) :
    nums ≠ [] ∧ nums.length ≤ segments ∧ segments ≤ nums.length + 1 ∧
      branchName floor = none := by
  unfold composerOperand at h
  cases hb : branchSeries b with
  | some series =>
    rw [hb] at h
    change (numericSegments series).map _ = some _ at h
    obtain ⟨n, hn, e⟩ := Option.map_eq_some_iff.mp h
    cases e
    have ne := mapM_ne_nil hn (splitOnP_ne_nil _ _)
    refine ⟨ne, by omega, by omega, ?_⟩
    have pre : series <+: b := by
      unfold branchSeries at hb
      obtain ⟨head, hh, e⟩ := Option.bind_eq_some_iff.mp hb
      have h1 : head <+: stripBuild b := stripDev_prefix hh
      have h2 : series <+: head := by
        split at e
        · next x rest er =>
          split at e
          · cases e
            have : head = rest.reverse ++ ['.', x] := by
              rw [← List.reverse_reverse head, er]
              simp
            exact this ▸ List.prefix_append ..
          · cases e
        · cases e
      exact h2.trans (h1.trans (List.takeWhile_prefix _))
    obtain ⟨tail, e⟩ := pre
    exact e ▸ numbers_head hn tail
  | none =>
    rw [hb] at h
    dsimp only at h
    have pre := split_prefix b
    generalize splitCore b = parts at h pre
    obtain ⟨core, suffix⟩ := parts
    change (numericSegments core).map _ = some _ at h
    obtain ⟨n, hn, e⟩ := Option.map_eq_some_iff.mp h
    cases e
    have ne := mapM_ne_nil hn (splitOnP_ne_nil _ _)
    refine ⟨ne, Nat.le_refl _, by omega, ?_⟩
    cases suffix with
    | some sfx => exact numbers_head hn _
    | none =>
      dsimp only
      split
      · simpa using numbers_head hn []
      · exact numbers_head hn _

theorem in_range_iff {floor : Str} (hf : branchName floor = none) {nums : List Nat} {locked : Nat}
    (some_ : 1 ≤ locked) (le : locked ≤ nums.length) {ceiling : List Nat} {init : List Nat}
    {x : Nat} (taken : nums.take locked = init ++ [x]) (top : ceiling = init ++ [x + 1])
    (v : Str) :
    (segmentRange nums locked floor).any (fun range => range.contains (stripV v)) = true ↔
      ComposerInRange v floor ceiling := by
  have _ := some_
  unfold segmentRange ComposerInRange ComposerStartsNumeric
  rw [ite_eq_right (by omega), taken, incrementLast_snoc, ← top]
  exact contains_iff hf (by simp [top]) _

theorem caret_iff (v bound : Str) :
    satisfiesCaret (stripV v) bound = true ↔ ComposerInCaret v bound := by
  unfold satisfiesCaret ComposerInCaret
  rw [operand_eq]
  cases h : composerOperand bound with
  | none => simp
  | some o =>
    obtain ⟨nums, segments, floor⟩ := o
    obtain ⟨ne, -, -, hf⟩ := operand_shape h
    obtain ⟨init, x, ht, hc, -⟩ := caret_ceiling ne
    have pos : 1 ≤ lockLength nums := by
      rcases Nat.eq_zero_or_pos (lockLength nums) with z | z
      · rw [z, List.take_zero] at ht
        exact absurd ht.symm (by simp)
      · exact z
    exact in_range_iff hf pos (lock_le ne) ht hc v

theorem length_dropWhile_reverse (p : Str → Bool) (l : List Str) :
    (l.reverse.dropWhile p).reverse.length < l.length ↔ l.getLast?.any p = true := by
  rw [← List.head?_reverse, List.length_reverse, ← List.length_reverse (as := l)]
  cases l.reverse with
  | nil => simp
  | cons a t =>
    cases ha : p a with
    | true =>
      have := (List.dropWhile_sublist (l := t) p).length_le
      simp [ha]
      omega
    | false => simp [ha]

theorem tildeOperand_eq (bound : Str) : tildeOperand bound = composerTildeText bound := by
  obtain ⟨first, rest, hs⟩ := List.exists_cons_of_ne_nil (splitOnP_ne_nil (· == '.') bound)
  unfold tildeOperand wildcardPrefix composerTildeText composerSegments
  rw [hs]
  dsimp only
  simp only [length_dropWhile_reverse]
  cases rest.getLast?.any Heuristic.isWildcard <;> simp

theorem tilde_iff (v bound : Str) :
    satisfiesTilde (stripV v) bound = true ↔ ComposerInTilde v bound := by
  unfold satisfiesTilde ComposerInTilde
  rw [tildeOperand_eq, operand_eq]
  cases h : composerOperand (composerTildeText bound) with
  | none => simp
  | some o =>
    obtain ⟨nums, segments, floor⟩ := o
    obtain ⟨ne, low, high, hf⟩ := operand_shape h
    have len : 1 ≤ nums.length := List.length_pos_iff.mpr ne
    have le : max (segments - 1) 1 ≤ nums.length := by omega
    have taken : nums.take (max (segments - 1) 1) ≠ [] := by
      intro e
      rcases List.take_eq_nil_iff.mp e with h | h
      · omega
      · exact ne h
    obtain ⟨init, x, ht⟩ : ∃ init x, nums.take (max (segments - 1) 1) = init ++ [x] :=
      ⟨_, _, (List.dropLast_concat_getLast taken).symm⟩
    have ceiling : composerTildeCeiling nums segments = init ++ [x + 1] := by
      simp [composerTildeCeiling, ht]
    exact in_range_iff hf (by omega) le ht ceiling v

theorem plain_iff (v s : Str) (h : wild s = false) :
    (match wildcardPrefix s with
      | some prefix_ => (wildcardRange prefix_).any fun range => range.contains (stripV v)
      | none =>
        stripV v == s ||
          (hasValidCore s && hasValidCore (stripV v) && compareVersions (stripV v) s == .eq)) = true ↔
      ComposerInPlain v s := by
  obtain ⟨first, rest, hs⟩ := List.exists_cons_of_ne_nil (splitOnP_ne_nil (· == '.') s)
  unfold wild at h
  unfold wildcardPrefix ComposerInPlain composerSegments
  rw [hs] at h ⊢
  have last : (first :: rest).getLast?.any Heuristic.isWildcard =
      rest.getLast?.any Heuristic.isWildcard := by
    cases rest with
    | nil => simpa using h
    | cons b r => rw [List.getLast?_cons_cons]
  dsimp only
  simp only [length_dropWhile_reverse, last]
  cases hw : rest.getLast?.any Heuristic.isWildcard with
  | false =>
    simp only [Bool.false_eq_true, ite_false, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq,
      and_assoc]
  | true =>
    have kept : ((first :: rest).reverse.dropWhile Heuristic.isWildcard).reverse =
        first :: (rest.reverse.dropWhile Heuristic.isWildcard).reverse := by
      rw [List.reverse_cons, List.dropWhile_append]
      split
      · next empty =>
        have all : ∀ x ∈ rest, Heuristic.isWildcard x = true := by
          intro x hx
          exact all_of_dropWhile_nil (List.isEmpty_iff.mp empty) x (List.mem_reverse.mpr hx)
        have hf : Heuristic.isWildcard first = false := by
          rw [Bool.eq_false_iff]
          intro hf
          rw [List.all_cons, hf, Bool.true_and] at h
          rw [List.all_eq_true.mpr all] at h
          cases h
        rw [List.isEmpty_iff.mp empty]
        simp [hf]
      · simp
    simp only [ite_true, kept]
    generalize List.intercalate ['.']
      (first :: (rest.reverse.dropWhile Heuristic.isWildcard).reverse) = p
    unfold wildcardRange ComposerInWildcard composerNumbers composerSegments numericSegments
      ComposerStartsNumeric
    cases hm : (splitOnP (· == '.') (stripV p)).mapM parseNumber with
    | none => simp
    | some nums =>
      have ne : nums ≠ [] := mapM_ne_nil hm (splitOnP_ne_nil _ _)
      obtain ⟨init, x, rfl⟩ : ∃ init x, nums = init ++ [x] :=
        ⟨_, _, (List.dropLast_concat_getLast ne).symm⟩
      have len : (init ++ [x]).length ≠ 0 := by simp
      simp only [Option.bind_some, segmentRange, Nat.lt_irrefl, ite_false, List.take_length,
        incrementLast_snoc, Option.map_some, Option.any_some, List.getLast?_concat,
        Option.getD_some, List.dropLast_concat]
      have floor := branch_join_dev ne
      rw [contains_iff floor (by simp), key_join_dev ne]

theorem mem_stripFlag {a : Str} {c : Char} (h : c ∈ (stripFlag a).1) : c ∈ a := by
  obtain ⟨f, -, e⟩ := stripFlag_spec a
  rw [e]
  exact List.mem_append_left _ h

theorem parse_operand {s a : Str} {op : Op} (h : splitComparator s = some (op, a))
    (sp : ∀ c ∈ a, isSpace c = false) :
    parseComparator s = some (op, stripV (stripFlag a).1, (stripFlag a).2) := by
  have t : trim a = a := trim_of_no_space sp
  have t' : trim (stripFlag a).1 = (stripFlag a).1 := by
    refine trim_of_no_space fun c hc => sp c ?_
    obtain ⟨f, -, e⟩ := stripFlag_spec a
    rw [e]
    exact List.mem_append_left _ hc
  simp only [parseComparator, h, Option.map_some, t, t']

theorem flagModifier_eq (f : Stability) : flagModifier f = composerFlagWord f := by
  cases f <;> rfl

theorem bound_eq (op : Op) (hop : (op == .eq) = false) (a : Str) :
    comparatorBound op (stripV (stripFlag a).1) (stripFlag a).2 =
      composerQualifiedBound (plainBound op) a := by
  unfold comparatorBound composerQualifiedBound
  simp only [hop, Bool.false_eq_true, ite_false]
  generalize stripV (stripFlag a).1 = text
  have words : (stripFlag a).2.bind flagModifier = (stripFlag a).2.bind composerFlagWord := by
    cases (stripFlag a).2 with
    | none => rfl
    | some f => exact flagModifier_eq f
  rw [words]
  cases (stripFlag a).2.bind composerFlagWord with
  | none => rfl
  | some word =>
    dsimp only
    unfold stableBase
    generalize splitCore text = parts
    obtain ⟨core, suffix⟩ := parts
    cases core with
    | nil => simp
    | cons c cs =>
      cases suffix with
      | none => simp
      | some sfx =>
        cases hs : sfx.map Char.toLower == ['s', 't', 'a', 'b', 'l', 'e'] with
        | true => simp [beq_iff_eq.mp hs]
        | false =>
          have ne : sfx.map Char.toLower ≠ ['s', 't', 'a', 'b', 'l', 'e'] := by simpa using hs
          cases hp : isStablePatch sfx <;> simp [ne, hp]

theorem bound_lower (op : Op) (h : op = .ge ∨ op = .lt) (a : Str) :
    comparatorBound op (stripV (stripFlag a).1) (stripFlag a).2 =
      composerQualifiedBound composerDevBound a := by
  have : plainBound op = composerDevBound := by
    funext x
    rcases h with rfl | rfl <;> exact devForm_eq x
  rw [bound_eq op (by rcases h with rfl | rfl <;> rfl), this]

theorem bound_strict (op : Op) (h : op = .le ∨ op = .gt ∨ op = .ne) (a : Str) :
    comparatorBound op (stripV (stripFlag a).1) (stripFlag a).2 = composerQualifiedBound id a := by
  have : plainBound op = id := by
    funext x
    rcases h with rfl | rfl | rfl <;> rfl
  rw [bound_eq op (by rcases h with rfl | rfl | rfl <;> rfl), this]

theorem bound_equal (a : Str) :
    comparatorBound .eq (stripV (stripFlag a).1) (stripFlag a).2 = stripV (stripFlag a).1 := rfl

theorem split_gt {a : Str} (h : ∀ b, a = '=' :: b → False) :
    splitComparator ('>' :: a) = some (.gt, a) := by
  cases a with
  | nil => rfl
  | cons d t =>
    simp [splitComparator]

theorem split_lt {a : Str} (h : ∀ b, a = '=' :: b → False) (h' : ∀ b, a = '>' :: b → False) :
    splitComparator ('<' :: a) = some (.lt, a) := by
  cases a with
  | nil => rfl
  | cons d t =>
    have : d ≠ '=' := fun e => h t (by rw [e])
    have : d ≠ '>' := fun e => h' t (by rw [e])
    simp [splitComparator, *]

theorem split_eq {a : Str} (h : ∀ b, a = '=' :: b → False) :
    splitComparator ('=' :: a) = some (.eq, a) := by
  cases a with
  | nil => rfl
  | cons d t =>
    simp [splitComparator]

theorem admit_comparator (v : Str) {s a : Str} {op : Op} (h : splitComparator s = some (op, a))
    (sp : ∀ c ∈ a, isSpace c = false) :
    admitClause (stripV v) s =
      op.admits (relate (stripV v)
        (comparatorBound op (stripV (stripFlag a).1) (stripFlag a).2)) := by
  unfold admitClause
  split
  · simp [splitComparator] at h
  · simp [splitComparator] at h
  · rw [parse_operand h sp]

theorem admit_iff (v s : Str) (hs : ∀ c ∈ s, isSpace c = false) (ne : s ≠ [])
    (hw : wild s = false) (hv : wild (stripV s) = false) :
    admitClause (stripV v) s = true ↔ ComposerInClause v s := by
  have part : ∀ (a : Str), (∀ c ∈ a, c ∈ s) → ∀ c ∈ a, isSpace c = false :=
    fun a ha c hc => hs c (ha c hc)
  unfold ComposerInClause
  split
  · exact caret_iff v _
  · exact tilde_iff v _
  iterate 8
    · rw [admit_comparator v]
      case h =>
        first
          | rfl
          | exact split_gt (by assumption)
          | exact split_lt (by assumption) (by assumption)
          | exact split_eq (by assumption)
      case sp => exact part _ fun c hc => by simp [hc]
      simp only [bound_lower .ge (Or.inl rfl), bound_lower .lt (Or.inr rfl),
        bound_strict .le (Or.inl rfl), bound_strict .gt (Or.inr (Or.inl rfl)),
        bound_strict .ne (Or.inr (Or.inr rfl)), bound_equal]
      simp only [admits_ge, admits_le, admits_gt, admits_lt, admits_eq, admits_ne,
        composerBoundRel, composerStrictRel, composerEqualRel]
  next h₁ h₂ h₃ h₄ h₅ h₆ h₇ h₈ h₉ h₁₀ =>
  have none_ : parseComparator s = none := by
    rw [parseComparator, Option.map_eq_none_iff]
    unfold splitComparator
    split
    · exact absurd rfl (h₃ _)
    · exact absurd rfl (h₄ _)
    · exact absurd rfl (h₅ _)
    · exact absurd rfl (h₆ _)
    · exact absurd rfl (h₇ _)
    · exact absurd rfl (h₈ _)
    · exact absurd rfl (h₉ _)
    · exact absurd rfl (h₁₀ _)
    · rfl
  have single : ¬(s = [] ∨ Heuristic.isWildcard s = true) := by
    rintro (h | h)
    · exact ne h
    · rw [wild_of_isWildcard h] at hw
      cases hw
  have segments : ¬(composerSegments (stripV s)).all Heuristic.isWildcard = true := fun h => by
    rw [composerSegments] at h
    rw [wild, h] at hv
    cases hv
  rw [ite_eq_right single, ite_eq_right segments, ← plain_iff v s hw]
  unfold admitClause
  split
  · exact absurd rfl (h₁ _)
  · exact absurd rfl (h₂ _)
  · rw [none_]
    exact Iff.rfl

theorem wild_head {s : Str} (hw : wild s = true) :
    ∃ c cs, s = c :: cs ∧ (c = 'x' ∨ c = 'X' ∨ c = '*') := by
  cases s with
  | nil => exact absurd hw (by decide)
  | cons c cs =>
    refine ⟨c, cs, rfl, ?_⟩
    cases hc : c == '.' with
    | true =>
      rw [wild, splitOnP_cons_sep (p := (· == '.')) hc] at hw
      simp [Heuristic.isWildcard] at hw
    | false =>
      obtain ⟨piece, rest, e⟩ := List.exists_cons_of_ne_nil (splitOnP_ne_nil (· == '.') cs)
      rw [wild, splitOnP_cons_other (p := (· == '.')) hc e, List.all_cons, Bool.and_eq_true] at hw
      have := hw.1
      simp only [Heuristic.isWildcard, Bool.or_eq_true, beq_iff_eq, List.cons.injEq] at this
      rcases this with (⟨rfl, -⟩ | ⟨rfl, -⟩) | ⟨rfl, -⟩
      · exact Or.inl rfl
      · exact Or.inr (Or.inl rfl)
      · exact Or.inr (Or.inr rfl)

/-- A clause of wildcards alone starts with its `v` or a wildcard, so no operator reads it. -/
theorem stem_head_wild {w : Str} (h : Word w) (hw : wild (stem w) = true) :
    ∃ c cs, composerStem w = c :: cs ∧ (c = 'v' ∨ c = 'x' ∨ c = 'X' ∨ c = '*') := by
  have nc : (splitComparator (stripV w)).isSome = false :=
    Bool.eq_false_iff.mpr fun hc => by
      rw [word_comparator h hc] at hw
      cases hw
  rw [composerStem_eq, nc]
  simp only [Bool.false_eq_true, ite_false]
  split
  · exact ⟨'v', _, rfl, Or.inl rfl⟩
  · obtain ⟨c, cs, hs, hc⟩ := wild_head hw
    exact ⟨c, cs, hs, Or.inr hc⟩

/-- `*`, `x` and `X` admit every version; any other clause of wildcards alone admits what
`>=0.0.0.0-dev` does. -/
theorem eval_wild (v : Str) {w : Str} (h : Word w) (hw : wild (stem w) = true) :
    evalWord admitLeaf (stripV v) w = true ↔ ComposerInClause v (composerStem w) := by
  have nc : (splitComparator (stripV w)).isSome = false :=
    Bool.eq_false_iff.mpr fun hc => by
      rw [word_comparator h hc] at hw
      cases hw
  obtain ⟨c, cs, hs, hc⟩ := stem_head_wild h hw
  have shape : ComposerInClause v (composerStem w) ↔
      if composerStem w = [] ∨ Heuristic.isWildcard (composerStem w) = true then True
      else if (composerSegments (stripV (composerStem w))).all Heuristic.isWildcard = true then
        ComposerOrdered (composerBoundRel v ['0', '.', '0', '.', '0', '.', '0']) (· ≠ .lt)
      else ComposerInPlain v (composerStem w) := by
    rw [hs]
    rcases hc with rfl | rfl | rfl | rfl <;> exact Iff.rfl
  have segments : (composerSegments (stripV (composerStem w))).all Heuristic.isWildcard = true := by
    rw [composerStem_eq, nc]
    simp only [Bool.false_eq_true, ite_false]
    split
    · exact hw
    · obtain ⟨d, ds, e, hd⟩ := wild_head hw
      have : stripV (stem w) = stem w := by
        rw [e]
        exact stripV_cons_other (by rcases hd with rfl | rfl | rfl <;> decide)
      rw [this]
      exact hw
  have whole : (composerStem w = [] ∨ Heuristic.isWildcard (composerStem w) = true) ↔
      matchAll w = true := by
    rw [composerStem_eq, nc, matchAll]
    simp only [Bool.false_eq_true, ite_false, Bool.and_eq_true, beq_iff_eq]
    split
    · next hv =>
      refine iff_of_false ?_ fun hm => hv.1 hm.1
      rintro (he | he)
      · cases he
      · simp [Heuristic.isWildcard] at he
    · next hv =>
      have same : stripV w = w := Classical.not_not.mp fun ne => hv ⟨ne, hw⟩
      simp [same, stem_ne_nil h]
  rw [shape]
  unfold evalWord
  rw [stripAffixes_word h]
  cases hm : matchAll w with
  | true =>
    rw [ite_eq_left (whole.mpr hm)]
    simp [admitLeaf]
  | false =>
    have partly : ¬(composerStem w = [] ∨ Heuristic.isWildcard (composerStem w) = true) :=
      fun x => by
        have := whole.mp x
        rw [hm] at this
        cases this
    rw [ite_eq_right partly, ite_eq_left segments]
    simp only [hw, Bool.false_eq_true, ite_false, ite_true]
    show admitClause (stripV v) anyNumericVersion = true ↔ _
    rw [admit_iff v anyNumericVersion (by decide) (by decide) (by decide) (by decide)]
    have bound : composerQualifiedBound composerDevBound
          ['0', '.', '0', '.', '0', '.', '0', '-', 'd', 'e', 'v'] =
        composerQualifiedBound composerDevBound ['0', '.', '0', '.', '0', '.', '0'] := by decide
    show ComposerOrdered (composerBoundRel v _) _ ↔ _
    unfold composerBoundRel
    rw [bound]

theorem eval_admit_iff (v : Str) {w : Str} (h : Word w) :
    evalWord admitLeaf (stripV v) w = true ↔ ComposerInClause v (composerStem w) := by
  cases hw : wild (stem w) with
  | true => exact eval_wild v h hw
  | false =>
    have nm : matchAll w = false := by
      rw [matchAll, Bool.and_eq_false_iff]
      refine Or.inr (Bool.eq_false_iff.mpr fun x => ?_)
      rw [wild_of_isWildcard x] at hw
      cases hw
    unfold evalWord
    rw [stripAffixes_word h, nm, hw]
    exact admit_iff v _ (stem_no_space h) (stem_nonempty h) (wild_composerStem h hw)
      (by rw [stripV_composerStem h hw]; exact wild_composerStem h hw)

theorem satisfies_word (v : Str) {w : Str} (h : Word w) :
    satisfies v w = evalWord admitLeaf (stripV v) w :=
  walk_word admitLeaf v h

theorem satisfies_word_iff (v : Str) {w : Str} (h : Word w) :
    satisfies v w = true ↔ ComposerInClause v (composerStem w) := by
  rw [satisfies_word v h]
  exact eval_admit_iff v h

theorem all_single (r : Bool) : admitLeaf.combineAnd [r] = r := by simp [admitLeaf]

theorem any_single (r : Bool) : excludeLeaf.combineAnd [r] = r := by simp [excludeLeaf]

theorem composerText_eq (and_ : Char) (groups : List (List Str)) :
    composerText and_ groups = union (groups.map (join and_)) := rfl

/-- A requirement of words is satisfied exactly when one group has all its words satisfied. -/
theorem satisfies_text {and_ : Char} (hand : and_ = ' ' ∨ and_ = ',') {v : Str}
    (hv : stripV (stripV v) = stripV v) {groups : List (List Str)} (hne : groups ≠ [])
    (h : ∀ g ∈ groups, Group g) :
    satisfies v (composerText and_ groups) =
      groups.any fun g => g.all fun w => satisfies v w := by
  rw [composerText_eq, satisfies, walk_union admitLeaf all_single hv hand hne h]
  have inner : ∀ g ∈ groups, admitLeaf.combineAnd (g.map (evalWord admitLeaf (stripV v))) =
      g.all fun w => satisfies v w := by
    intro g hg
    have e : g.map (evalWord admitLeaf (stripV v)) = g.map fun w => satisfies v w :=
      List.map_congr_left fun w hw => (satisfies_word v ((h g hg).2 w hw)).symm
    rw [e]
    show (g.map fun w => satisfies v w).all id = _
    rw [List.all_map]
    rfl
  rw [Bool.eq_iff_iff, List.any_eq_true, List.any_eq_true]
  constructor
  · rintro ⟨g, hg, p⟩
    exact ⟨g, hg, inner g hg ▸ p⟩
  · rintro ⟨g, hg, p⟩
    exact ⟨g, hg, (inner g hg).symm ▸ p⟩

theorem group_of_clauses {g : List Str} (ne : g ≠ []) (h : ∀ c ∈ g, ComposerClause c) :
    Group g :=
  ⟨ne, fun c hc => word_of_clause (h c hc)⟩

/-! ## Surrounding whitespace -/

theorem trim_decomp (s : Str) : ∃ lead tail, s = lead ++ trim s ++ tail ∧
    (∀ c ∈ lead, isSpace c = true) ∧ ∀ c ∈ tail, isSpace c = true := by
  refine ⟨s.takeWhile isSpace, ((trimStart s).reverse.takeWhile isSpace).reverse, ?_, ?_, ?_⟩
  · have inner : trimStart s =
        trim s ++ ((trimStart s).reverse.takeWhile isSpace).reverse := by
      have h := congrArg List.reverse
        (List.takeWhile_append_dropWhile (p := isSpace) (l := (trimStart s).reverse))
      rw [List.reverse_append, List.reverse_reverse] at h
      exact h.symm
    rw [List.append_assoc, ← inner]
    exact (List.takeWhile_append_dropWhile ..).symm
  · exact fun c hc => List.all_eq_true.mp (List.all_takeWhile ..) c hc
  · exact fun c hc => List.all_eq_true.mp (List.all_takeWhile ..) c (List.mem_reverse.mp hc)

theorem trim_pad {lead tail s : Str} (hl : ∀ c ∈ lead, isSpace c = true)
    (ht : ∀ c ∈ tail, isSpace c = true) : trim (lead ++ s ++ tail) = trim s := by
  have left : trimStart (lead ++ s ++ tail) = trimStart (s ++ tail) := by
    rw [List.append_assoc, trimStart, List.dropWhile_append_of_pos hl]
    rfl
  have tailNil : tail.dropWhile isSpace = [] := by
    have h := List.dropWhile_append_of_pos (l₂ := []) ht
    simpa using h
  have right : trimStart (trimStart (s ++ tail)).reverse =
      trimStart (trimStart s).reverse := by
    unfold trimStart
    rw [List.dropWhile_append]
    split
    · next empty => rw [tailNil, List.isEmpty_iff.mp empty]
    · rw [List.reverse_append,
        List.dropWhile_append_of_pos fun c hc => ht c (List.mem_reverse.mp hc)]
  rw [trim, trim, left, right]

theorem space_not_hash {c : Char} (h : isSpace c = true) : (c == '#') = false :=
  beq_false_of_ne fun e => by
    rw [e] at h
    exact absurd h (by decide)

theorem dropReferences_spaces {tail : Str} (ht : ∀ c ∈ tail, isSpace c = true) (b : Bool) :
    dropReferences b tail = tail := by
  induction tail generalizing b with
  | nil => rfl
  | cons c cs ih =>
    have hc := ht c (List.mem_cons_self ..)
    have sep : isTermSeparator c = true := by simp [isTermSeparator, hc]
    simp [dropReferences, space_not_hash hc, sep, ih fun x hx => ht x (List.mem_cons_of_mem _ hx)]

theorem dropReferences_tail {tail : Str} (ht : ∀ c ∈ tail, isSpace c = true) (s : Str) (b : Bool) :
    dropReferences b (s ++ tail) = dropReferences b s ++ tail := by
  induction s generalizing b with
  | nil => simp [dropReferences, dropReferences_spaces ht]
  | cons c cs ih =>
    simp only [List.cons_append, dropReferences, ih]
    generalize (if (c == '#') = true then true else
      if isTermSeparator c = true then false else b) = x
    cases x <;> rfl

theorem dropReferences_lead {lead : Str} (hl : ∀ c ∈ lead, isSpace c = true) (s : Str) :
    dropReferences false (lead ++ s) = lead ++ dropReferences false s := by
  induction lead with
  | nil => rfl
  | cons c cs ih =>
    have hc := hl c (List.mem_cons_self ..)
    have sep : isTermSeparator c = true := by simp [isTermSeparator, hc]
    simp [dropReferences, space_not_hash hc, sep, ih fun x hx => hl x (List.mem_cons_of_mem _ hx)]

theorem stripAffixes_trim (r : Str) :
    stripAffixes (stripReferences (trim r)) = stripAffixes (stripReferences r) := by
  obtain ⟨lead, tail, e, hl, ht⟩ := trim_decomp r
  have h : trim (stripReferences r) = trim (stripReferences (trim r)) := by
    conv => lhs; rw [e]
    rw [stripReferences, stripReferences, dropReferences_tail ht, dropReferences_lead hl,
      trim_pad hl ht]
  unfold stripAffixes
  rw [h]

theorem split_lead {p : Char → Bool} {lead s first : Str} {rest : List Str}
    (hl : ∀ c ∈ lead, p c = false) (h : splitOnP p s = first :: rest) :
    splitOnP p (lead ++ s) = (lead ++ first) :: rest := by
  induction lead with
  | nil => exact h
  | cons c cs ih =>
    exact splitOnP_cons_other (hl c (List.mem_cons_self ..))
      (ih fun x hx => hl x (List.mem_cons_of_mem _ hx))

theorem split_tail {p : Char → Bool} {tail : Str} (ht : ∀ c ∈ tail, p c = false) (s : Str) :
    ∃ init last, splitOnP p s = init ++ [last] ∧ splitOnP p (s ++ tail) = init ++ [last ++ tail] := by
  induction s with
  | nil => exact ⟨[], [], rfl, splitOnP_none ht⟩
  | cons c cs ih =>
    obtain ⟨init, last, plain, padded⟩ := ih
    cases hc : p c with
    | true =>
      exact ⟨[] :: init, last, by rw [splitOnP_cons_sep hc, plain]; rfl,
        by rw [List.cons_append, splitOnP_cons_sep hc, padded]; rfl⟩
    | false =>
      cases init with
      | nil =>
        exact ⟨[], c :: last, splitOnP_cons_other hc plain,
          by rw [List.cons_append]; exact splitOnP_cons_other hc padded⟩
      | cons a l =>
        exact ⟨(c :: a) :: l, last, splitOnP_cons_other hc plain,
          by rw [List.cons_append]; exact splitOnP_cons_other hc padded⟩

theorem space_not_pipe {c : Char} (h : isSpace c = true) : (c == '|') = false :=
  beq_false_of_ne fun e => by
    rw [e] at h
    exact absurd h (by decide)

theorem splitOr_pad {lead tail s : Str} (hl : ∀ c ∈ lead, isSpace c = true)
    (ht : ∀ c ∈ tail, isSpace c = true) :
    (splitOr (lead ++ s ++ tail)).map trim = (splitOr s).map trim := by
  have left : ∀ x, trim (lead ++ x) = trim x := fun x => by
    have h := trim_pad (s := x) (tail := []) hl (by simp)
    rwa [List.append_nil] at h
  have right : ∀ x, trim (x ++ tail) = trim x := fun x =>
    trim_pad (lead := []) (by simp) ht
  obtain ⟨init, last, plain, padded⟩ :=
    split_tail (p := (· == '|')) (tail := tail) (fun c hc => space_not_pipe (ht c hc)) s
  have lp : ∀ c ∈ lead, (c == '|') = false := fun c hc => space_not_pipe (hl c hc)
  cases init with
  | nil =>
    have whole := split_lead (p := (· == '|')) lp (s := s ++ tail) (first := last ++ tail)
      (rest := []) padded
    rw [List.append_assoc, splitOr, splitOr, whole, plain]
    simp [left, right]
  | cons a l =>
    have whole := split_lead (p := (· == '|')) lp (s := s ++ tail) (first := a)
      (rest := l ++ [last ++ tail]) padded
    rw [List.append_assoc, splitOr, splitOr, whole, plain]
    simp [left, right]

theorem walk_trim (leaf : Leaf) (v r : Str) : walk leaf v (trim r) = walk leaf v r := by
  obtain ⟨lead, tail, e, hl, ht⟩ := trim_decomp r
  have h : stripReferences r = lead ++ stripReferences (trim r) ++ tail := by
    conv => lhs; rw [e]
    rw [stripReferences, stripReferences, dropReferences_tail ht, dropReferences_lead hl]
  unfold walk
  dsimp only
  rw [h]
  generalize stripReferences (trim r) = x
  have pipes : (lead ++ x ++ tail).contains '|' = x.contains '|' := by
    have no : ∀ l : Str, (∀ c ∈ l, isSpace c = true) → '|' ∉ l := fun l hl m =>
      absurd (hl '|' m) (by decide)
    rw [Bool.eq_iff_iff, List.contains_iff_mem, List.contains_iff_mem, List.mem_append,
      List.mem_append]
    simp [no lead hl, no tail ht]
  have affixes : stripAffixes (lead ++ x ++ tail) = stripAffixes x := by
    unfold stripAffixes
    rw [trim_pad hl ht]
  have blank : ∀ l : List Str, hasBlankBranch l = (l.map trim).any List.isEmpty := fun l => by
    induction l with
    | nil => simp only [hasBlankBranch, List.map_nil, List.any_nil]
    | cons a l ih =>
      rw [hasBlankBranch] at ih ⊢
      simp only [List.map_cons, List.any_cons, ih]
  have any : ∀ l : List Str,
      (l.any fun b => walkBranch leaf (stripV v) (trim b)) =
        (l.map trim).any (walkBranch leaf (stripV v)) := fun l => by
    induction l with
    | nil => simp only [List.map_nil, List.any_nil]
    | cons a l ih => simp only [List.map_cons, List.any_cons, ih]
  rw [pipes, affixes, trim_pad hl ht, blank (splitOr (lead ++ x ++ tail)), any (splitOr (lead ++ x ++ tail)),
    any (splitOr x), blank (splitOr x), splitOr_pad hl ht]

theorem mem_trim {s : Str} {c : Char} (h : c ∈ trim s) : c ∈ s := by
  obtain ⟨lead, tail, e, -, -⟩ := trim_decomp s
  rw [e]
  exact List.mem_append_left _ (List.mem_append_right _ h)

theorem mem_stripV {s : Str} {c : Char} (h : c ∈ stripV s) : c ∈ s := by
  cases s with
  | nil => exact h
  | cons a as =>
    rw [stripV] at h
    split at h
    · exact List.mem_cons_of_mem _ h
    · exact h

theorem mem_dropReferences {s : Str} {b : Bool} {c : Char} (h : c ∈ dropReferences b s) :
    c ∈ s := by
  induction s generalizing b with
  | nil => exact h
  | cons a as ih =>
    rw [dropReferences] at h
    generalize (if (a == '#') = true then true else
      if isTermSeparator a = true then false else b) = x at h
    cases x with
    | true => exact List.mem_cons_of_mem _ (ih h)
    | false =>
      rcases List.mem_cons.mp h with rfl | h
      · exact List.mem_cons_self ..
      · exact List.mem_cons_of_mem _ (ih h)

theorem mem_stripAffixes {s y : Str} (h : stripAffixes s = some y) :
    ∀ c ∈ y, c ∈ s ∨ c ∈ anyNumericVersion := by
  let branch := if (stripV (trim s)).isEmpty then trim s else stripV (trim s)
  have shape : stripAffixes s = if (parseComparator branch).isSome then some branch
      else if (trim (stripFlag branch).1).isEmpty ||
        (branch == trim s && Heuristic.isWildcard (trim (stripFlag branch).1)) then none
      else if (splitOnP (· == '.') (trim (stripFlag branch).1)).all Heuristic.isWildcard then
        some anyNumericVersion
      else some (trim (stripFlag branch).1) := rfl
  have whole : ∀ c ∈ branch, c ∈ s := by
    intro c flag
    apply mem_trim
    simp only [branch] at flag
    split at flag
    · exact flag
    · exact mem_stripV flag
  rw [shape] at h
  split at h
  · rw [← Option.some.inj h]
    exact fun c hc => Or.inl (whole c hc)
  split at h
  · cases h
  split at h
  · rw [← Option.some.inj h]
    exact fun c hc => Or.inr hc
  rw [← Option.some.inj h]
  intro c hc
  refine Or.inl (whole c ?_)
  obtain ⟨f, -, e⟩ := stripFlag_spec branch
  rw [e]
  exact List.mem_append_left _ (mem_trim hc)

theorem no_pipe_affixes {r y : Str} (h : '|' ∉ r)
    (e : stripAffixes (stripReferences r) = some y) : y.contains '|' = false := by
  rw [Bool.eq_false_iff]
  intro hc
  rcases mem_stripAffixes e _ (List.contains_iff_mem.mp hc) with hm | hm
  · exact h (mem_dropReferences hm)
  · exact absurd hm (by decide)

theorem no_pipe_references {r : Str} (h : '|' ∉ r) : (stripReferences r).contains '|' = false := by
  rw [Bool.eq_false_iff]
  exact fun hc => h (mem_dropReferences (List.contains_iff_mem.mp hc))

theorem orGapBranches_no_pipe {r : Str} (h : '|' ∉ r) : orGapBranches r = none := by
  unfold orGapBranches
  simp only [no_pipe_references h, Bool.not_false, ite_true]

/-! ## What the exclusion walk answers true to, the admitting walk answers false to -/

theorem clause_exclude {u c : Str} (h : excludeClause u c = true) : admitClause u c = false := by
  unfold excludeClause at h
  cases hp : parseComparator c with
  | none => rw [hp] at h; cases h
  | some p =>
    obtain ⟨op, bound, flag⟩ := p
    rw [hp] at h
    simp only [Bool.and_eq_true, beq_iff_eq, Bool.not_eq_eq_eq_not, Bool.not_true] at h
    obtain ⟨rfl, hc⟩ := h
    unfold admitClause
    split
    · simp [parseComparator, splitComparator] at hp
    · simp [parseComparator, splitComparator] at hp
    · rw [hp]
      exact hc

theorem walkWord_exclude {u w : Str} (h : walkWord excludeLeaf u w = true) :
    walkWord admitLeaf u w = false := by
  unfold walkWord at h ⊢
  split at h
  · cases h
  · next c e =>
    exact clause_exclude h

theorem walkClauses_exclude {u y : Str} (h : walkClauses excludeLeaf u y = true) :
    walkClauses admitLeaf u y = false := by
  have anyE : ∀ r, excludeLeaf.combineAnd r = r.any id := fun _ => rfl
  have allA : ∀ r, admitLeaf.combineAnd r = r.all id := fun _ => rfl
  have oneE : excludeLeaf.clause = excludeClause := rfl
  have oneA : admitLeaf.clause = admitClause := rfl
  have edgeE : ∀ v e b, excludeLeaf.edge v e b = false := fun _ _ _ => rfl
  have words_case : ∀ l : List Str, (l.map (walkWord excludeLeaf u)).any id = true →
      (l.map (walkWord admitLeaf u)).all id = false := by
    intro l hl
    obtain ⟨b, hb, ht⟩ := List.any_eq_true.mp hl
    obtain ⟨w, hw, rfl⟩ := List.mem_map.mp hb
    rw [List.all_eq_false]
    exact ⟨_, List.mem_map_of_mem hw, by rw [walkWord_exclude ht]; decide⟩
  unfold walkClauses at h ⊢
  dsimp only at h ⊢
  cases hr : hyphenRange (normalizeAnd y) with
  | some range =>
    obtain ⟨lower, upper, extra⟩ := range
    simp only [hr, anyE, allA, edgeE, List.any_cons, id_eq, Bool.false_or] at h ⊢
    rw [List.all_cons, List.all_cons, words_case extra h, Bool.and_false, Bool.and_false]
  | none =>
    simp only [hr] at h ⊢
    generalize words (normalizeAnd y) = l at h ⊢
    match l with
    | first :: second :: rest =>
      simp only [anyE, allA] at h ⊢
      exact words_case _ h
    | [] =>
      simp only [oneE, oneA] at h ⊢
      exact clause_exclude h
    | [a] =>
      dsimp only at h ⊢
      cases e : stripAffixes a with
      | none => rw [e] at h; cases h
      | some c =>
        rw [e] at h
        exact clause_exclude h

theorem walk_exclude (v : Str) {r : Str} (hp : '|' ∉ r) (h : walk excludeLeaf v r = true) :
    walk admitLeaf v r = false := by
  unfold walk at h ⊢
  simp only [no_pipe_references hp, Bool.false_eq_true, ite_false] at h ⊢
  cases e : stripAffixes (stripReferences r) with
  | none => rw [e] at h; cases h
  | some y =>
    rw [e] at h
    exact walkClauses_exclude h

/-! ## Recognition of a joined requirement -/

theorem containsText_iff (needle s : Str) : containsText needle s = true ↔ needle <:+: s := by
  induction s with
  | nil => simp [containsText]
  | cons c cs ih =>
    rw [containsText, Bool.or_eq_true, List.isPrefixOf_iff_prefix, ih, List.infix_cons_iff]

theorem startsIdentifier_append {s : Str} (t : Str) (h : startsIdentifier s = true) :
    startsIdentifier (s ++ t) = true := by
  cases s with
  | nil => cases h
  | cons c cs => exact h

theorem afterIdentifier_append {later : Char → Bool} {s : Str} {d : Char} (t : Str)
    (h : (afterIdentifier later s).any (fun x => x.head? == some d) = true) :
    (afterIdentifier later (s ++ t)).any (fun x => x.head? == some d) = true := by
  unfold afterIdentifier at h ⊢
  cases s with
  | nil => simp [startsIdentifier] at h
  | cons c cs =>
    split at h
    · next start =>
      rw [ite_eq_left (startsIdentifier_append t start)]
      simp only [List.cons_append, List.drop_succ_cons, List.drop_zero, Option.any_some] at h ⊢
      rw [List.dropWhile_append]
      split
      · next empty => rw [List.isEmpty_iff.mp empty] at h; cases h
      · cases hd : cs.dropWhile later with
        | nil => rw [hd] at h; cases h
        | cons a as => rw [hd] at h; exact h
    · cases h

theorem hasContent_append {skip s : Str} (t : Str) (h : hasContent skip s = true) :
    hasContent skip (s ++ t) = true := by
  have grow : ∀ x : Str, (match x.dropWhile isAsciiSpace with
        | c :: _ => c != '}' && c != '%'
        | [] => false) = true →
      (match (x ++ t).dropWhile isAsciiSpace with
        | c :: _ => c != '}' && c != '%'
        | [] => false) = true := by
    intro x hx
    rw [List.dropWhile_append]
    cases hd : x.dropWhile isAsciiSpace with
    | nil => rw [hd] at hx; cases hx
    | cons a as => rw [hd] at hx; exact hx
  cases s with
  | nil => cases h
  | cons c cs =>
    unfold hasContent at h ⊢
    simp only [List.cons_append] at h ⊢
    cases hs : skip.contains c with
    | true =>
      simp only [hs, ite_true] at h ⊢
      exact grow cs h
    | false =>
      simp only [hs, Bool.false_eq_true, ite_false] at h ⊢
      exact grow (c :: cs) h

theorem dollarForm_append {s : Str} (t : Str) (h : dollarForm s = true) :
    dollarForm (s ++ t) = true := by
  unfold dollarForm at h
  split at h
  · exact startsIdentifier_append t h
  · exact afterIdentifier_append t h
  · next h₁ h₂ =>
    cases s with
    | nil => cases h
    | cons c cs =>
      unfold dollarForm
      split
      · next e =>
        simp only [List.cons_append, List.cons.injEq] at e
        exact absurd (by rw [e.1]) (h₁ cs)
      · next e =>
        simp only [List.cons_append, List.cons.injEq] at e
        exact absurd (by rw [e.1]) (h₂ cs)
      · exact startsIdentifier_append t h

theorem placeholderAt_append {s : Str} (t : Str) (h : placeholderAt s = true) :
    placeholderAt (s ++ t) = true := by
  unfold placeholderAt at h ⊢
  rw [Bool.or_eq_true] at h ⊢
  rcases h with h | h
  · refine Or.inl ?_
    split at h
    · exact dollarForm_append t h
    · exact afterIdentifier_append t h
    · exact afterIdentifier_append t h
    · cases h
  · refine Or.inr ?_
    split at h
    · exact hasContent_append t h
    · exact hasContent_append t h
    · exact hasContent_append t h
    · cases h

theorem hasPlaceholder_right {s : Str} (t : Str) (h : hasPlaceholder s = true) :
    hasPlaceholder (s ++ t) = true := by
  induction s with
  | nil => cases h
  | cons c cs ih =>
    rw [hasPlaceholder, Bool.or_eq_true] at h
    rw [List.cons_append, hasPlaceholder, Bool.or_eq_true]
    exact h.imp (placeholderAt_append t) ih

theorem hasPlaceholder_left (p : Str) {s : Str} (h : hasPlaceholder s = true) :
    hasPlaceholder (p ++ s) = true := by
  induction p with
  | nil => exact h
  | cons c cs ih => rw [List.cons_append, hasPlaceholder, ih, Bool.or_true]

theorem hasPlaceholder_trim {r : Str} (h : hasPlaceholder r = false) :
    hasPlaceholder (trim r) = false := by
  obtain ⟨lead, tail, e, -, -⟩ := trim_decomp r
  rw [Bool.eq_false_iff] at h ⊢
  intro ht
  apply h
  rw [e]
  exact hasPlaceholder_right _ (hasPlaceholder_left _ ht)

/-- A character that opens no placeholder by itself. -/
def Calm (c : Char) : Prop := c ≠ '$' ∧ c ≠ '@' ∧ c ≠ '%' ∧ c ≠ '{'

theorem placeholderAt_calm {c : Char} {rest : Str} (h : Calm c) (hr : rest.head? ≠ some '%') :
    placeholderAt (c :: rest) = false := by
  obtain ⟨h₁, h₂, h₃, h₄⟩ := h
  unfold placeholderAt
  rw [Bool.or_eq_false_iff]
  constructor
  · split <;> simp_all
  · split <;> simp_all

theorem hasPlaceholder_calm {a x : Str} (ha : ∀ c ∈ a, Calm c) (hx : x.head? ≠ some '%') :
    hasPlaceholder (a ++ x) = hasPlaceholder x := by
  induction a with
  | nil => rfl
  | cons c cs ih =>
    have next : (cs ++ x).head? ≠ some '%' := by
      cases cs with
      | nil => exact hx
      | cons d ds =>
        intro e
        cases e
        exact (ha '%' (List.mem_cons_of_mem _ (List.mem_cons_self ..))).2.2.1 rfl
    rw [List.cons_append, hasPlaceholder,
      placeholderAt_calm (ha c (List.mem_cons_self ..)) next, Bool.false_or,
      ih fun y hy => ha y (List.mem_cons_of_mem _ hy)]

/-- What follows a word in a joined requirement. -/
def Boundary (x : Str) : Prop := ∀ c, x.head? = some c → c = ' ' ∨ c = ',' ∨ c = '|'

theorem calm_alpha {c : Char} (h : c.isAlpha = true) : Calm c := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> rintro rfl <;> exact absurd h (by decide)

theorem calm_stem {op pre core : Str} (ho : IsOp op) (hp : IsPre pre) (hc : IsCore core) :
    ∀ c ∈ op ++ pre ++ core, Calm c := by
  intro c hm
  have noat := (plain_stemChars ho hp hc c hm).2
  have cases_ : isOperatorChar c = true ∨ c.isAlpha = true ∨ isTok c = true := by
    rcases List.mem_append.mp hm with hm | hm
    · rcases List.mem_append.mp hm with hm | hm
      · exact Or.inl (op_chars ho c hm)
      · rcases pre_chars hp c hm with rfl | rfl
        all_goals exact Or.inr (Or.inl (by decide))
    · exact Or.inr (Or.inr (hc.2 c hm))
  refine ⟨?_, noat, ?_, ?_⟩
  all_goals
    rintro rfl
    rcases cases_ with h | h | h <;> exact absurd h (by decide)

theorem hasPlaceholder_word {w x : Str} (h : Word w) (hx : Boundary x) :
    hasPlaceholder (w ++ x) = hasPlaceholder x := by
  have pct : x.head? ≠ some '%' := by
    intro e
    rcases hx _ e with h | h | h <;> exact absurd h (by decide)
  obtain ⟨op, pre, core, flag, rfl, ho, hp, hc, hf⟩ := h
  rcases hf with rfl | ⟨word, rfl, hw⟩
  · rw [List.append_nil]
    exact hasPlaceholder_calm (calm_stem ho hp hc) pct
  have letters := flag_alpha hw
  have word_ne : word ≠ [] := by
    rintro rfl
    exact absurd hw (by decide)
  obtain ⟨l, ls, rfl⟩ := List.exists_cons_of_ne_nil word_ne
  have start : (('@' :: (l :: ls)) ++ x).head? ≠ some '%' := by simp
  rw [List.append_assoc (op ++ pre ++ core), hasPlaceholder_calm (calm_stem ho hp hc) start]
  have later : ∀ c ∈ ls, (isWordChar c || c == '.' || c == '-') = true := by
    intro c hc
    simp [isWordChar, Char.isAlphanum, letters c (List.mem_cons_of_mem _ hc)]
  have stop : x.dropWhile (fun c => isWordChar c || c == '.' || c == '-') = x := by
    cases x with
    | nil => rfl
    | cons d ds =>
      rcases hx d rfl with rfl | rfl | rfl <;> rfl
  have at_ : placeholderAt ('@' :: (l :: ls ++ x)) = false := by
    have ident : startsIdentifier (l :: (ls ++ x)) = true := by
      simp [startsIdentifier, letters l (List.mem_cons_self ..)]
    have noClose : (x.head? == some '@') = false := by
      apply beq_false_of_ne
      intro e
      rcases hx _ e with h | h | h <;> exact absurd h (by decide)
    simp only [placeholderAt, List.cons_append, afterIdentifier, ident, ite_true,
      List.drop_succ_cons, List.drop_zero, List.dropWhile_append_of_pos later, stop,
      Option.any_some, noClose]
    rfl
  rw [List.cons_append, hasPlaceholder, at_, Bool.false_or,
    hasPlaceholder_calm (fun c hc => calm_alpha (letters c hc)) pct]

theorem hasPlaceholder_sep {c : Char} (h : c = ' ' ∨ c = ',' ∨ c = '|') (x : Str)
    (hx : x.head? ≠ some '%') : hasPlaceholder (c :: x) = hasPlaceholder x := by
  have calm : Calm c := by
    rcases h with rfl | rfl | rfl <;> exact ⟨by decide, by decide, by decide, by decide⟩
  rw [hasPlaceholder, placeholderAt_calm calm hx, Bool.false_or]

theorem head_word_append {w x : Str} (h : Word w) {d : Char} (hd : isOperatorChar d = false ∧
    d ≠ 'v' ∧ d ≠ 'V' ∧ d.isDigit = false ∧ d ≠ '*' ∧ d ≠ 'x' ∧ d ≠ 'X') :
    (w ++ x).head? ≠ some d := by
  obtain ⟨a, t, e, -⟩ := word_head h
  have := word_head_ne h hd
  rw [e] at this ⊢
  exact this

/-- A joined text of words starts with a word. -/
theorem join_starts {sep : Char} {ws : List Str} (h : Group ws) :
    ∃ w x, join sep ws = w ++ x ∧ Word w := by
  obtain ⟨hne, hw⟩ := h
  match ws, hne, hw with
  | [w], _, hw => exact ⟨w, [], by rw [join_one, List.append_nil], hw w (by simp)⟩
  | w :: w' :: r, _, hw => exact ⟨w, _, join_cons .., hw w (by simp)⟩

theorem union_starts {sep : Char} {gs : List (List Str)} (hne : gs ≠ [])
    (h : ∀ g ∈ gs, Group g) : ∃ w x, union (gs.map (join sep)) = w ++ x ∧ Word w := by
  obtain ⟨g, r, rfl⟩ := List.exists_cons_of_ne_nil hne
  obtain ⟨w, x, e, hw⟩ := join_starts (sep := sep) (h g (List.mem_cons_self ..))
  cases r with
  | nil => exact ⟨w, x, by rw [List.map_cons, List.map_nil, union_one, e], hw⟩
  | cons g' r' =>
    refine ⟨w, x ++ ' ' :: '|' :: '|' :: ' ' :: union ((g' :: r').map (join sep)), ?_, hw⟩
    rw [List.map_cons, List.map_cons, union_cons, e, List.append_assoc]

theorem not_pct_of_word {w x : Str} (h : Word w) : (w ++ x).head? ≠ some '%' :=
  head_word_append h (by decide)

/-- A property of texts that holds of a union once it passes words and separators. -/
theorem union_induction {P : Str → Prop} {sep : Char} (hs : sep = ' ' ∨ sep = ',')
    (nil : P [])
    (word : ∀ w x, Word w → Boundary x → P x → P (w ++ x))
    (glue : ∀ w x, Word w → P (w ++ x) → P (sep :: (w ++ x)))
    (bar : ∀ w x, Word w → P (w ++ x) → P (' ' :: '|' :: '|' :: ' ' :: (w ++ x)))
    {gs : List (List Str)} (h : ∀ g ∈ gs, Group g) : P (union (gs.map (join sep))) := by
  have group : ∀ (g : List Str), Group g → ∀ x, Boundary x → P x → P (join sep g ++ x) := by
    intro g ⟨hne, hw⟩ x hx px
    induction g with
    | nil => exact absurd rfl hne
    | cons w ws ih =>
      have hw₀ := hw w (List.mem_cons_self ..)
      cases ws with
      | nil => rw [join_one]; exact word w x hw₀ hx px
      | cons w' r =>
        have tail := ih (by simp) fun y hy => hw y (List.mem_cons_of_mem _ hy)
        obtain ⟨a, y, e, ha⟩ := join_starts (sep := sep) (ws := w' :: r)
          ⟨by simp, fun y hy => hw y (List.mem_cons_of_mem _ hy)⟩
        rw [join_cons, List.append_assoc, List.cons_append]
        refine word w _ hw₀ (fun c hc => ?_) ?_
        · cases hc
          rcases hs with h | h
          · exact Or.inl h
          · exact Or.inr (Or.inl h)
        · rw [e, List.append_assoc] at tail ⊢
          exact glue a _ ha tail
  induction gs with
  | nil => exact nil
  | cons g r ih =>
    have hg := h g (List.mem_cons_self ..)
    cases r with
    | nil =>
      have := group g hg [] (by simp [Boundary]) nil
      rwa [List.append_nil, ← union_one (join sep g)] at this
    | cons g' r' =>
      have tail := ih fun y hy => h y (List.mem_cons_of_mem _ hy)
      obtain ⟨a, y, e, ha⟩ := union_starts (sep := sep) (gs := g' :: r') (by simp)
        fun y hy => h y (List.mem_cons_of_mem _ hy)
      rw [List.map_cons, List.map_cons, union_cons, ← List.map_cons]
      rw [e] at tail ⊢
      refine group g hg _ (fun c hc => ?_) (bar a y ha tail)
      cases hc
      exact Or.inl rfl

theorem sep_cases {sep : Char} (hs : sep = ' ' ∨ sep = ',') : sep = ' ' ∨ sep = ',' ∨ sep = '|' :=
  hs.imp_right Or.inl

theorem hasPlaceholder_union {sep : Char} (hs : sep = ' ' ∨ sep = ',') {gs : List (List Str)}
    (h : ∀ g ∈ gs, Group g) : hasPlaceholder (union (gs.map (join sep))) = false := by
  refine union_induction (P := fun s => hasPlaceholder s = false) hs rfl ?_ ?_ ?_ h
  · intro w x hw hx px
    rw [hasPlaceholder_word hw hx, px]
  · intro w x hw p
    rw [hasPlaceholder_sep (sep_cases hs) _ (not_pct_of_word hw), p]
  · intro w x hw p
    rw [hasPlaceholder_sep (Or.inl rfl) _ (by simp),
      hasPlaceholder_sep (Or.inr (Or.inr rfl)) _ (by simp),
      hasPlaceholder_sep (Or.inr (Or.inr rfl)) _ (by simp),
      hasPlaceholder_sep (Or.inl rfl) _ (not_pct_of_word hw), p]

theorem no_as_union {sep : Char} (hs : sep = ' ' ∨ sep = ',') {gs : List (List Str)}
    (h : ∀ g ∈ gs, Group g) : ¬[' ', 'a'] <:+: union (gs.map (join sep)) := by
  have skip : ∀ (c : Char) (x : Str), (c = ' ' → x.head? ≠ some 'a') → ¬[' ', 'a'] <:+: x →
      ¬[' ', 'a'] <:+: c :: x := by
    intro c x hc hx hi
    rcases List.infix_cons_iff.mp hi with hp | hi
    · rw [List.cons_prefix_cons] at hp
      obtain ⟨e, hp⟩ := hp
      apply hc e.symm
      obtain ⟨t, ht⟩ := hp
      rw [← ht]
      rfl
    · exact hx hi
  refine union_induction (P := fun s => ¬[' ', 'a'] <:+: s) hs (by simp) ?_ ?_ ?_ h
  · intro w x hw _ px
    have free : ∀ c ∈ w, c ≠ ' ' := by
      intro c hc e
      have := not_space_plain (word_chars hw c hc)
      rw [e] at this
      exact absurd this (by decide)
    clear hw
    induction w with
    | nil => exact px
    | cons c cs ih =>
      exact skip c _ (fun e => absurd e (free c (List.mem_cons_self ..)))
        (ih fun y hy => free y (List.mem_cons_of_mem _ hy))
  · intro w x hw p
    exact skip _ _ (fun _ => head_word_append hw (by decide)) p
  · intro w x hw p
    refine skip _ _ (by simp) (skip _ _ (by simp) (skip _ _ (by simp) ?_))
    exact skip _ _ (fun _ => head_word_append hw (by decide)) p

/-- The pieces of a text between term separators. -/
def terms (s : Str) : List Str := (splitOnP isTermSeparator s).filter (!·.isEmpty)

theorem terms_sep {c : Char} (h : isTermSeparator c = true) (x : Str) :
    terms (c :: x) = terms x := by
  rw [terms, splitOnP_cons_sep h, List.filter_cons_of_neg (by simp), terms]

theorem word_no_separator {w : Str} (h : Word w) : ∀ c ∈ w, isTermSeparator c = false := by
  intro c hc
  have p := word_chars h c hc
  have : c ≠ ' ' := by
    intro e
    have := not_space_plain p
    rw [e] at this
    exact absurd this (by decide)
  simp [isTermSeparator, not_space_plain p, p.2.2.1, p.2.2.2.1]

theorem terms_word {w : Str} (h : Word w) {c : Char} (hc : isTermSeparator c = true) (x : Str) :
    terms (w ++ c :: x) = w :: terms x := by
  rw [terms, splitOnP_first (word_no_separator h) hc,
    List.filter_cons_of_pos (by simp [word_ne_nil h]), terms]

theorem terms_one {w : Str} (h : Word w) : terms w = [w] := by
  rw [terms, splitOnP_none (word_no_separator h),
    List.filter_cons_of_pos (by simp [word_ne_nil h]), List.filter_nil]

theorem terms_join {ws : List Str} (h : Group ws) (x : Str) :
    terms (join ' ' ws ++ ' ' :: x) = ws ++ terms x ∧ terms (join ' ' ws) = ws := by
  obtain ⟨hne, hw⟩ := h
  induction ws with
  | nil => exact absurd rfl hne
  | cons w ws ih =>
    have hw₀ := hw w (List.mem_cons_self ..)
    cases ws with
    | nil =>
      rw [join_one]
      exact ⟨terms_word hw₀ (by decide) x, terms_one hw₀⟩
    | cons w' r =>
      have tail := ih (by simp) fun y hy => hw y (List.mem_cons_of_mem _ hy)
      rw [join_cons, List.append_assoc, List.cons_append, terms_word hw₀ (by decide),
        terms_word hw₀ (by decide), tail.1, tail.2]
      exact ⟨rfl, rfl⟩

theorem terms_union {gs : List (List Str)} (h : ∀ g ∈ gs, Group g) :
    terms (union (gs.map (join ' '))) = gs.flatten := by
  induction gs with
  | nil => rfl
  | cons g r ih =>
    have hg := h g (List.mem_cons_self ..)
    cases r with
    | nil =>
      rw [List.map_cons, List.map_nil, union_one, (terms_join hg []).2]
      simp
    | cons g' r' =>
      rw [List.map_cons, List.map_cons, union_cons, ← List.map_cons, (terms_join hg _).1,
        terms_sep (by decide), terms_sep (by decide), terms_sep (by decide),
        ih fun y hy => h y (List.mem_cons_of_mem _ hy), List.flatten_cons (l := g)]

theorem join_append (sep : Char) {a b : List Str} (ha : a ≠ []) (hb : b ≠ []) :
    join sep (a ++ b) = join sep a ++ sep :: join sep b := by
  induction a with
  | nil => exact absurd rfl ha
  | cons x xs ih =>
    cases xs with
    | nil =>
      obtain ⟨y, ys, rfl⟩ := List.exists_cons_of_ne_nil hb
      rw [List.singleton_append, join_cons, join_one]
    | cons x' r =>
      have := ih (by simp)
      rw [List.cons_append, List.cons_append] at *
      rw [join_cons, this, join_cons]
      simp

/-- A text `normalize_operator_spacing` keeps, as one token of a space-joined list. -/
def Token (w : Str) : Prop :=
  (∀ c ∈ w, isSpace c = false) ∧
    ∀ c, w.getLast? = some c → (c == '>' || c == '<' || c == '=') = false

theorem normalizeOps_tokens {ws : List Str} (h : ∀ w ∈ ws, Token w ∧ w ≠ []) :
    normalizeOps false (join ' ' ws) = join ' ' ws := by
  induction ws with
  | nil => rfl
  | cons w ws ih =>
    obtain ⟨⟨hs, hl⟩, -⟩ := h w (List.mem_cons_self ..)
    have after : (w.getLast?.elim false fun c => c == '>' || c == '<' || c == '=') = false := by
      cases e : w.getLast? with
      | none => rfl
      | some c => exact hl c e
    cases ws with
    | nil =>
      have := normalizeOps_nospace hs false (by simp) []
      simpa [join_one, normalizeOps] using this
    | cons w' r =>
      have tail := ih fun y hy => h y (List.mem_cons_of_mem _ hy)
      rw [join_cons, normalizeOps_nospace hs false (by simp), after]
      simp only [normalizeOps, Bool.false_and, Bool.false_eq_true, ite_false]
      rw [show (' ' == '>' || ' ' == '<' || ' ' == '=') = false from rfl, tail]

/-- A scan that meets no bare operator drops no flag. -/
theorem dropSpacedFrom_id (text token : Str) (free : ∀ c ∈ token, isTermSeparator c = false)
    (h : ∀ t ∈ splitOnP isTermSeparator (token.reverse ++ text),
      spacedOperators.contains t = false) :
    dropSpacedFrom false token text = token.reverse ++ text := by
  induction text generalizing token with
  | nil => rw [dropSpacedFrom, dropSpacedTerm_false, List.append_nil]
  | cons c cs ih =>
    have back : ∀ x ∈ token.reverse, isTermSeparator x = false := fun x hx =>
      free x (List.mem_reverse.mp hx)
    cases hc : isTermSeparator c with
    | true =>
      rw [splitOnP_first back hc] at h
      have after : afterOperator false token.reverse = false := by
        unfold afterOperator
        split
        · rfl
        · exact h _ (List.mem_cons_self ..)
      have tail := ih [] (by simp) fun t ht => h t (List.mem_cons_of_mem _ (by simpa using ht))
      simp only [dropSpacedFrom, hc, ite_true, dropSpacedTerm_false, after, tail,
        List.reverse_nil, List.nil_append]
    | false =>
      have e : (c :: token).reverse ++ cs = token.reverse ++ c :: cs := by simp
      have tail := ih (c :: token) (by
        intro x hx
        rcases List.mem_cons.mp hx with rfl | hx
        · exact hc
        · exact free x hx) (by rwa [e])
      simp only [dropSpacedFrom, hc, Bool.false_eq_true, ite_false, tail, e]

theorem dropSpaced_terms {s : Str} (h : ∀ t ∈ terms s, spacedOperators.contains t = false) :
    dropSpacedFlags s = s := by
  refine dropSpacedFrom_id s [] (by simp) fun t ht => ?_
  cases e : t.isEmpty with
  | true => rw [List.isEmpty_iff.mp e]; decide
  | false => exact h t (List.mem_filter.mpr ⟨ht, by simp [e]⟩)

theorem normalizeAnd_union {sep : Char} (hs : sep = ' ' ∨ sep = ',') {gs : List (List Str)}
    (hne : gs ≠ []) (h : ∀ g ∈ gs, Group g) :
    normalizeAnd (union (gs.map (join sep))) = union (gs.map (join ' ')) := by
  have comma : ((union (gs.map (join sep))).map fun c => if c == ',' then ' ' else c) =
      union (gs.map (join ' ')) := by
    clear hne
    induction gs with
    | nil => rfl
    | cons g r ih =>
      have hg := (h g (List.mem_cons_self ..)).2
      cases r with
      | nil => simp only [List.map_cons, List.map_nil, union_one, map_comma_join hs hg]
      | cons g' r' =>
        rw [List.map_cons, List.map_cons, union_cons, ← List.map_cons, List.map_append,
          map_comma_join hs hg]
        simp only [List.map_cons (a := ' '), List.map_cons (a := '|')]
        rw [ih fun y hy => h y (List.mem_cons_of_mem _ hy)]
        conv => rhs; rw [List.map_cons, List.map_cons, union_cons, ← List.map_cons]
        rfl
  have tokens : ∀ l : List (List Str), l ≠ [] → (∀ g ∈ l, Group g) →
      ∃ ws : List Str, ws ≠ [] ∧ union (l.map (join ' ')) = join ' ' ws ∧
        ∀ w ∈ ws, Token w ∧ w ≠ [] := by
    intro l hl hg
    have word : ∀ w, Word w → Token w ∧ w ≠ [] := fun w hw =>
      ⟨⟨fun c hc => not_space_plain (word_chars hw c hc), fun c hc => word_last hw hc⟩,
        word_ne_nil hw⟩
    induction l with
    | nil => exact absurd rfl hl
    | cons g r ih =>
      have g₀ := hg g (List.mem_cons_self ..)
      cases r with
      | nil =>
        exact ⟨g, g₀.1, by rw [List.map_cons, List.map_nil, union_one],
          fun w hw => word w (g₀.2 w hw)⟩
      | cons g' r' =>
        obtain ⟨ws, hws, e, ht⟩ := ih (by simp) fun y hy => hg y (List.mem_cons_of_mem _ hy)
        refine ⟨g ++ (['|', '|'] :: ws), by simp, ?_, fun w hw => ?_⟩
        · obtain ⟨y, ys, rfl⟩ := List.exists_cons_of_ne_nil hws
          rw [join_append ' ' g₀.1 (by simp), join_cons, ← e, List.map_cons, List.map_cons,
            union_cons, ← List.map_cons]
          rfl
        · rcases List.mem_append.mp hw with hw | hw
          · exact word w (g₀.2 w hw)
          rcases List.mem_cons.mp hw with rfl | hw
          · refine ⟨⟨by decide, fun c hc => ?_⟩, by simp⟩
            cases hc
            rfl
          · exact ht w hw
  obtain ⟨ws, -, e, ht⟩ := tokens gs hne h
  have kept : dropSpacedFlags (union (gs.map (join ' '))) = union (gs.map (join ' ')) := by
    refine dropSpaced_terms fun t mem => ?_
    rw [terms_union h] at mem
    obtain ⟨g, hg, ht⟩ := List.mem_flatten.mp mem
    exact word_not_operator ((h g hg).2 t ht)
  rw [normalizeAnd, comma, glueOps, kept, e, normalizeOps_tokens ht]

theorem constraintTerms_union {sep : Char} (hs : sep = ' ' ∨ sep = ',') {gs : List (List Str)}
    (hne : gs ≠ []) (h : ∀ g ∈ gs, Group g) :
    constraintTerms (normalizeAnd (union (gs.map (join sep)))) = gs.flatten := by
  rw [normalizeAnd_union hs hne h, ← terms_union h]
  have framed : Framed (union (gs.map (join ' '))) :=
    (framed_union (by simpa using hne) fun b hb => by
      obtain ⟨g, hg, rfl⟩ := List.mem_map.mp hb
      exact framed_join (Or.inl rfl) (h g hg)).1
  have hash : ∀ c ∈ union (gs.map (join ' ')), c ≠ '#' := by
    intro c hc
    rcases framed.1 c hc with p | rfl | rfl | rfl
    · exact p.2.2.2.2
    all_goals decide
  have keep : (splitOnP isTermSeparator (union (gs.map (join ' ')))).map (·.takeWhile (· != '#')) =
      splitOnP isTermSeparator (union (gs.map (join ' '))) := by
    conv => rhs; rw [← List.map_id (splitOnP _ _)]
    exact List.map_congr_left fun piece hp =>
      takeWhile_all fun c hc => bne_iff_ne.mpr (hash c (mem_split hp c hc))
  rw [constraintTerms, keep, terms]

theorem anyDevBranch_words {ws : List Str} (h : ∀ w ∈ ws, Word w) (previous : Option Str)
    (hp : previous ≠ some ['-']) :
    anyDevBranch previous ws = ws.any (isDevBranchTerm none none) := by
  induction ws generalizing previous with
  | nil => rfl
  | cons w ws ih =>
    have hw := h w (List.mem_cons_self ..)
    have next : ws.head? ≠ some ['-'] := by
      intro e
      exact word_ne_dash (h _ (List.mem_cons_of_mem _ (List.mem_of_head? e))) rfl
    have here : isDevBranchTerm previous ws.head? w = isDevBranchTerm none none w := by
      have start : ((none : Option Str) != some ['-']) = true := rfl
      simp only [isDevBranchTerm, start, bne_iff_ne.mpr hp, bne_iff_ne.mpr next]
    rw [anyDevBranch, List.any_cons, here,
      ih (fun y hy => h y (List.mem_cons_of_mem _ hy)) (some w) fun e =>
        word_ne_dash hw (Option.some.inj e)]

theorem unresolved_text {sep : Char} (hs : sep = ' ' ∨ sep = ',') {gs : List (List Str)}
    (hne : gs ≠ []) (h : ∀ g ∈ gs, ∀ c ∈ g, ComposerClause c) (hg : ∀ g ∈ gs, Group g) :
    isUnresolved (union (gs.map (join sep))) = false := by
  have framed : Framed (union (gs.map (join sep))) :=
    (framed_union (by simpa using hne) fun b hb => by
      obtain ⟨g, hm, rfl⟩ := List.mem_map.mp hb
      exact framed_join hs (hg g hm)).1
  have self : (union (gs.map (join sep)) ==
      ['s', 'e', 'l', 'f', '.', 'v', 'e', 'r', 's', 'i', 'o', 'n']) = false := by
    apply beq_false_of_ne
    intro e
    obtain ⟨w, x, e', hw⟩ := union_starts (sep := sep) hne hg
    exact head_word_append (x := x) hw (d := 's') (by decide) (by rw [← e', e]; rfl)
  have as_ : containsText [' ', 'a', 's', ' '] (union (gs.map (join sep))) = false := by
    rw [Bool.eq_false_iff]
    intro hc
    have long := (containsText_iff _ _).mp hc
    exact no_as_union hs hg (List.IsInfix.trans ⟨[], ['s', ' '], rfl⟩ long)
  have clause : ∀ c, (∃ g ∈ gs, c ∈ g) →
      isDevBranchTerm none none c = false ∧
        (c != ['-'] && !((operandOf c).head?.any fun x =>
          x.isAlphanum || x == '*' || x == '@')) = false := by
    intro c ⟨g, hm, hc⟩
    have cl := h g hm c hc
    have hw := word_of_clause cl
    have hu : isUnresolved c = false := by
      have := cl.1
      simp only [recognised, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true] at this
      exact this.1
    have one : constraintTerms (normalizeAnd c) = [c] := by
      have := constraintTerms_union (sep := ' ') (gs := [[c]]) (Or.inl rfl) (by simp)
        fun y hy => by
          rw [List.mem_singleton] at hy
          subst hy
          exact ⟨by simp, fun z hz => by rw [List.mem_singleton] at hz; exact hz ▸ hw⟩
      simpa [union_one, join_one] using this
    simp only [isUnresolved, trim_word hw, Bool.or_eq_false_iff] at hu
    obtain ⟨⟨-, dev⟩, op⟩ := hu
    rw [namesDevBranch, one, anyDevBranch, anyDevBranch, Bool.or_false] at dev
    rw [hasUnknownOperator, one, List.any_cons, List.any_nil, Bool.or_false] at op
    exact ⟨dev, op⟩
  have flat : ∀ c ∈ gs.flatten, ∃ g ∈ gs, c ∈ g := fun c hc => List.mem_flatten.mp hc
  have words : ∀ c ∈ gs.flatten, Word c := fun c hc => by
    obtain ⟨g, hm, hc⟩ := flat c hc
    exact (hg g hm).2 c hc
  have dev : namesDevBranch (union (gs.map (join sep))) = false := by
    rw [namesDevBranch, constraintTerms_union hs hne hg, anyDevBranch_words words none (by simp),
      List.any_eq_false]
    intro c hc
    simp [(clause c (flat c hc)).1]
  have op : hasUnknownOperator (union (gs.map (join sep))) = false := by
    rw [hasUnknownOperator, constraintTerms_union hs hne hg, List.any_eq_false]
    intro c hc
    rw [(clause c (flat c hc)).2]
    decide
  simp only [isUnresolved, trim_framed framed, self, as_, hasPlaceholder_union hs hg, dev, op,
    Bool.or_self]

/-- `compiles` of a text that names no development version. -/
theorem compiles_iff {r : Str} (hb : isBounded r = true) (hu : isUnresolved (trim r) = false) :
    (IsComposerDevForm (trim r) → compiles r = false) ∧
      (¬IsComposerDevForm (trim r) → compiles r = true) := by
  have e : compiles r = !(['d', 'e', 'v', '-'].isPrefixOf (trim r) ||
      ['-', 'd', 'e', 'v'].isSuffixOf (trim r) || containsText ['@', 'd', 'e', 'v'] (trim r)) := by
    simp only [compiles, hb, hu, Bool.true_and, Bool.false_or]
  have dev : (['d', 'e', 'v', '-'].isPrefixOf (trim r) ||
      ['-', 'd', 'e', 'v'].isSuffixOf (trim r) ||
        containsText ['@', 'd', 'e', 'v'] (trim r)) = true ↔ IsComposerDevForm (trim r) := by
    simp only [Bool.or_eq_true, List.isPrefixOf_iff_prefix, List.isSuffixOf_iff_suffix,
      containsText_iff, IsComposerDevForm, or_assoc]
  constructor
  · intro h
    rw [e, dev.mpr h]
    rfl
  · intro h
    rw [e, Bool.eq_false_iff.mpr fun x => h (dev.mp x)]
    rfl

/-! ## Exclusion and OR gaps -/

theorem splitComparator_ne {s a : Str} (h : splitComparator s = some (.ne, a)) :
    s = '!' :: '=' :: a ∨ s = '<' :: '>' :: a := by
  unfold splitComparator at h
  split at h <;> simp only [Option.some.injEq, Prod.mk.injEq, reduceCtorEq, false_and,
    true_and] at h
  · exact Or.inl (by rw [h])
  · exact Or.inr (by rw [h])

theorem eval_exclude_iff (v : Str) {w : Str} (h : Word w) :
    evalWord excludeLeaf (stripV v) w = true ↔ ComposerBans v w := by
  have nm : wild (stem w) = false → matchAll w = false := fun hw => by
    rw [matchAll, Bool.and_eq_false_iff]
    refine Or.inr (Bool.eq_false_iff.mpr fun x => ?_)
    rw [wild_of_isWildcard x] at hw
    cases hw
  unfold evalWord ComposerBans
  rw [stripAffixes_word h]
  have sp := stem_no_space h
  cases hw : wild (stem w) with
  | true =>
    obtain ⟨c, cs, hs, hc⟩ := stem_head_wild h hw
    have no : excludeClause (stripV v) anyNumericVersion = false := by
      unfold excludeClause
      rw [show parseComparator anyNumericVersion =
        some (.ge, ['0', '.', '0', '.', '0', '.', '0', '-', 'd', 'e', 'v'], none) by decide]
      rfl
    rw [hs]
    cases matchAll w <;> rcases hc with rfl | rfl | rfl | rfl <;> simp [excludeLeaf, no]
  | false =>
    simp only [nm hw, Bool.false_eq_true, ite_false]
    show excludeClause (stripV v) (composerStem w) = true ↔ _
    generalize composerStem w = s at sp
    have bans : ∀ a : Str, (∀ c ∈ a, c ∈ s) → splitComparator s = some (.ne, a) →
        (excludeClause (stripV v) s = true ↔ ComposerSame (composerStrictRel v a)) := by
      intro a ha hsplit
      unfold excludeClause
      rw [parse_operand hsplit fun c hc => sp c (ha c hc)]
      simp only [bound_strict .ne (Or.inr (Or.inr rfl)), beq_self_eq_true, Bool.true_and,
        Bool.not_eq_eq_eq_not, Bool.not_true, Bool.eq_false_iff, ne_eq, admits_ne,
        Classical.not_not, composerStrictRel]
    split
    · exact bans _ (fun c hc => by simp [hc]) rfl
    · exact bans _ (fun c hc => by simp [hc]) rfl
    · next h₁ h₂ =>
      refine iff_of_false (fun hx => ?_) id
      unfold excludeClause parseComparator at hx
      cases hsplit : splitComparator s with
      | none => simp [hsplit] at hx
      | some p =>
        obtain ⟨op, a⟩ := p
        simp only [hsplit, Option.map_some, Bool.and_eq_true, beq_iff_eq] at hx
        rw [hx.1] at hsplit
        rcases splitComparator_ne hsplit with h | h
        · exact h₁ _ h
        · exact h₂ _ h

/-- The eight comparator shapes. -/
def Shape (s : Str) : Prop :=
  (∃ a, s = '>' :: '=' :: a) ∨ (∃ a, s = '<' :: '=' :: a) ∨ (∃ a, s = '!' :: '=' :: a) ∨
    (∃ a, s = '<' :: '>' :: a) ∨ (∃ a, s = '>' :: a ∧ a.head? ≠ some '=') ∨
    (∃ a, s = '<' :: a ∧ a.head? ≠ some '=' ∧ a.head? ≠ some '>') ∨
    (∃ a, s = '=' :: '=' :: a) ∨ ∃ a, s = '=' :: a ∧ a.head? ≠ some '='

theorem comparator_shape {w : Str} (h : Word w) (hc : IsComposerComparator w) :
    Shape (composerStem w) := by
  have bang : ∀ a, composerStem w = '!' :: a → ∃ b, a = '=' :: b := by
    intro a ha
    rw [composerStem_eq] at ha
    split at ha
    · next some_ =>
      rw [ha] at some_
      cases a with
      | nil => cases some_
      | cons d t =>
        by_cases hd : d = '='
        · exact ⟨t, by rw [hd]⟩
        · simp [splitComparator, hd] at some_
    split at ha
    · cases ha
    · obtain ⟨op, pre, core, flag, rfl, ho, hp, hcore, hf⟩ := h
      rw [stem_parts ho hp hcore hf] at ha
      have known : knownOperators.all (fun o => o.head? != some '!' || o == ['!', '=']) = true := by
        decide
      cases op with
      | nil =>
        obtain ⟨⟨d, t, rfl, hd⟩, -⟩ := hcore
        simp only [ite_true, List.nil_append, List.cons.injEq] at ha
        rw [ha.1] at hd
        exact absurd hd (by decide)
      | cons o os =>
        have mem : (o :: os) ∈ knownOperators := by
          rcases ho with h | h
          · cases h
          · exact h
        simp only [List.cons_append, List.cons.injEq] at ha
        have := List.all_eq_true.mp known _ mem
        rw [ha.1] at this
        simp only [List.head?_cons, bne_self_eq_false, Bool.false_or, beq_iff_eq, List.cons.injEq,
          true_and] at this
        rw [this] at ha
        exact ⟨_, by
          have h := ha.2
          simp only [reduceCtorEq, ite_false, List.cons_append, List.nil_append] at h
          exact h.symm⟩
  unfold IsComposerComparator at hc
  unfold Shape
  generalize composerStem w = s at hc bang
  cases s with
  | nil => cases hc
  | cons c a =>
    simp only [List.head?_cons, Option.any_some, Bool.or_eq_true, beq_iff_eq] at hc
    rcases hc with ((rfl | rfl) | rfl) | rfl
    · cases a with
      | nil => simp
      | cons d t =>
        by_cases hd : d = '='
        · subst hd; simp
        · simp [hd]
    · cases a with
      | nil => simp
      | cons d t =>
        by_cases hd : d = '='
        · subst hd; simp
        by_cases hd' : d = '>'
        · subst hd'; simp
        · simp [hd, hd']
    · cases a with
      | nil => simp
      | cons d t =>
        by_cases hd : d = '='
        · subst hd; simp
        · simp [hd]
    · obtain ⟨b, rfl⟩ := bang a rfl
      simp

theorem branchBound_word {w : Str} (h : Word w) (hw : wild (stem w) = false) :
    branchBound w = intersectBounds .open .open [w] := by
  have sp : ∀ c ∈ w, isSpace c = false := fun c hc => not_space_plain (word_chars h c hc)
  have hne : w.isEmpty = false := by simp [word_ne_nil h]
  have norm : normalizeAnd w = w := by
    rw [normalizeAnd, map_comma_id fun c hm => (word_chars h c hm).2.2.1, glueOps,
      dropSpaced_word h]
    have := normalizeOps_nospace sp false (by simp) []
    simpa [normalizeOps] using this
  have hwords : words w = [w] := by
    rw [words, splitOnP_none sp]
    simp [hne]
  have noRange : hyphenRange w = none := by
    unfold hyphenRange
    rw [hwords]
  unfold branchBound
  have nm : matchAll w = false := by
    rw [matchAll, Bool.and_eq_false_iff]
    refine Or.inr (Bool.eq_false_iff.mpr fun x => ?_)
    rw [wild_of_isWildcard x] at hw
    cases hw
  rw [stripAffixes_word h, hw, nm]
  simp only [Bool.false_eq_true, ite_false, Option.bind_some, trim_word h, norm, noRange, hwords,
    List.isEmpty_cons]

theorem total_part : IsTotalPreorder cmpPart :=
  total_then (total_comap total_nat Part.rank) (total_comap total_nat Part.value)

theorem total_key : IsTotalPreorder cmpKey :=
  total_then (total_comap (total_pad total_nat 0) fun k : Key => k.parts)
    (total_comap (total_lex total_part) fun k : Key => k.qualifier)

theorem rawCompare_refl (b : Str) : rawCompare b b = .eq := by
  unfold rawCompare
  cases branchName b with
  | none => exact total_key.refl _
  | some x => exact total_str.refl x

/-- Only two releases are ordered, and then by `compare_versions`. -/
theorem ordered_relate (x b : Str) (p : Ordering → Prop) :
    ComposerOrdered (relate x b) p ↔
      branchName x = none ∧ branchName b = none ∧ p (rawCompare x b) := by
  unfold ComposerOrdered relate rawCompare
  cases branchName x with
  | none =>
    cases branchName b with
    | none => simp
    | some y => simp
  | some y =>
    cases branchName b with
    | none => simp
    | some z =>
      dsimp only
      split <;> simp

theorem stripAffixes_comparator {c : Char} {s : Str} (hc : isOperatorChar c = true)
    (h : ∀ x ∈ s, isSpace x = false ∧ x ≠ '@') : stripAffixes (c :: s) = some (c :: s) := by
  have facts : isSpace c = false ∧ c ≠ '@' ∧ c ≠ 'v' ∧ c ≠ 'V' ∧ c ≠ '.' ∧ c ≠ 'x' ∧ c ≠ 'X' ∧
      c ≠ '*' := by
    simp only [isOperatorChar, Bool.or_eq_true, beq_iff_eq] at hc
    rcases hc with ((((rfl | rfl) | rfl) | rfl) | rfl) | rfl <;> decide
  obtain ⟨sp, at_, v, v', dot, x, x', star⟩ := facts
  have solid : ∀ y ∈ c :: s, isSpace y = false := fun y hy =>
    (List.mem_cons.mp hy).elim (fun e => e ▸ sp) fun m => (h y m).1
  have noFlag : '@' ∉ c :: s := fun m =>
    (List.mem_cons.mp m).elim (fun e => at_ e.symm) fun m => (h '@' m).2 rfl
  have strip : stripV (c :: s) = c :: s := by simp [stripV, v, v']
  have notWild : (splitOnP (· == '.') (c :: s)).all Heuristic.isWildcard = false := by
    obtain ⟨piece, rest, e⟩ := List.exists_cons_of_ne_nil (splitOnP_ne_nil (· == '.') s)
    rw [splitOnP_cons_other (p := (· == '.')) (beq_false_of_ne dot) e]
    simp [Heuristic.isWildcard, x, x', star]
  have partly : Heuristic.isWildcard (c :: s) = false := by
    simp [Heuristic.isWildcard, x, x', star]
  simp only [stripAffixes, trim_of_no_space solid, strip, ite_self, stripFlag_none noFlag,
    notWild, partly, List.isEmpty_cons, Bool.and_false, Bool.or_false, Bool.false_eq_true,
    ite_false]

/-- The bounds of each comparator. -/
theorem intersect_comparator {w s a : Str} {op : Op} (e : stripAffixes w = some s)
    (h : splitComparator s = some (op, a)) (sp : ∀ c ∈ a, isSpace c = false) :
    let b := comparatorBound op (stripV (stripFlag a).1) (stripFlag a).2
    intersectBounds .open .open [w] =
      if (branchName b).isSome then none
      else
        match op with
        | .ge => some (.interval (.incl b) .open)
        | .le => some (.interval .open (.incl b))
        | .gt => some (.interval (.excl b) .open)
        | .lt => some (.interval .open (.excl b))
        | .eq => some (.interval (.incl b) (.incl b))
        | .ne => none := by
  intro b
  have parse := parse_operand h sp
  cases hb : (branchName b).isSome <;> cases op <;>
    simp [intersectBounds, e, clauseBound, parse, show comparatorBound _ _ _ = b from rfl, hb, b,
      rangeFromEdges, lowerEdge, upperEdge, tighterLower, tighterUpper, rawCompare_refl]

theorem comparator_gap (v : Str) {w : Str} (h : Word w) (hc : IsComposerComparator w) :
    ((branchName (stripV v) = none ∧ ∃ r, branchBound w = some r ∧
        (!admitsAtOrAbove rawCompare (stripV v) (upperEdge r)) = true) ↔
      ComposerPast v (composerStem w)) ∧
    ((branchName (stripV v) = none ∧ ∃ r, branchBound w = some r ∧
        (!admitsAtOrBelow rawCompare (stripV v) (lowerEdge r)) = true) ↔
      ComposerShort v (composerStem w)) := by
  have shape := comparator_shape h hc
  have notWild : wild (stem w) = false := by
    rw [Bool.eq_false_iff]
    intro hw
    obtain ⟨c, cs, hs, hc'⟩ := stem_head_wild h hw
    rw [IsComposerComparator, hs] at hc
    rcases hc' with rfl | rfl | rfl | rfl <;> exact absurd hc (by simp)
  have sp := stem_no_space h
  have affixes : stripAffixes w = some (composerStem w) := by
    have nm : matchAll w = false := by
      rw [matchAll, Bool.and_eq_false_iff]
      refine Or.inr (Bool.eq_false_iff.mpr fun x => ?_)
      rw [wild_of_isWildcard x] at notWild
      cases notWild
    rw [stripAffixes_word h, notWild, nm]
    rfl
  rw [branchBound_word h notWild]
  generalize composerStem w = s at sp shape affixes
  rcases shape with ⟨a, rfl⟩ | ⟨a, rfl⟩ | ⟨a, rfl⟩ | ⟨a, rfl⟩ | ⟨a, rfl, h₁⟩ | ⟨a, rfl, h₁, h₂⟩ |
    ⟨a, rfl⟩ | ⟨a, rfl, h₁⟩
  · have r := intersect_comparator (op := .ge) (a := a) affixes rfl
      fun c hm => sp c (by simp [hm])
    simp only [bound_lower .ge (Or.inl rfl)] at r
    rw [r]
    simp only [ComposerPast, ComposerShort, ordered_relate, composerBoundRel]
    rcases Option.eq_none_or_eq_some (branchName (composerQualifiedBound composerDevBound a)) with
      hb | ⟨y, hb⟩ <;> simp [hb, upperEdge, lowerEdge, admitsAtOrAbove, admitsAtOrBelow]
  · have r := intersect_comparator (op := .le) (a := a) affixes rfl
      fun c hm => sp c (by simp [hm])
    simp only [bound_strict .le (Or.inl rfl)] at r
    rw [r]
    simp only [ComposerPast, ComposerShort, ordered_relate, composerStrictRel]
    rcases Option.eq_none_or_eq_some (branchName (composerQualifiedBound id a)) with
      hb | ⟨y, hb⟩ <;> simp [hb, upperEdge, lowerEdge, admitsAtOrAbove, admitsAtOrBelow]
  · have r := intersect_comparator (op := .ne) (a := a) affixes rfl
      fun c hm => sp c (by simp [hm])
    rw [r]
    simp [ComposerPast, ComposerShort, ite_self]
  · have r := intersect_comparator (op := .ne) (a := a) affixes rfl
      fun c hm => sp c (by simp [hm])
    rw [r]
    simp [ComposerPast, ComposerShort, ite_self]
  · have split : splitComparator ('>' :: a) = some (.gt, a) := by
      cases a with
      | nil => rfl
      | cons d t =>
        have : d ≠ '=' := fun e => h₁ (by rw [e]; rfl)
        simp [splitComparator, this]
    have r := intersect_comparator affixes split fun c hm => sp c (by simp [hm])
    simp only [bound_strict .gt (Or.inr (Or.inl rfl))] at r
    rw [r]
    have p : ComposerPast v ('>' :: a) = False := rfl
    have q : ComposerShort v ('>' :: a) =
        ComposerOrdered (composerStrictRel v a) (· ≠ .gt) := by
      cases a with
      | nil => rfl
      | cons d t =>
        have : d ≠ '=' := fun e => h₁ (by rw [e]; rfl)
        simp [ComposerShort, this]
    rw [p, q]
    simp only [ordered_relate, composerStrictRel]
    rcases Option.eq_none_or_eq_some (branchName (composerQualifiedBound id a)) with
      hb | ⟨y, hb⟩ <;> simp [hb, upperEdge, lowerEdge, admitsAtOrAbove, admitsAtOrBelow]
  · have split : splitComparator ('<' :: a) = some (.lt, a) := by
      cases a with
      | nil => rfl
      | cons d t =>
        have : d ≠ '=' := fun e => h₁ (by rw [e]; rfl)
        have : d ≠ '>' := fun e => h₂ (by rw [e]; rfl)
        simp [splitComparator, *]
    have r := intersect_comparator affixes split fun c hm => sp c (by simp [hm])
    simp only [bound_lower .lt (Or.inr rfl)] at r
    rw [r]
    have p : ComposerPast v ('<' :: a) =
        ComposerOrdered (composerBoundRel v a) (· ≠ .lt) := by
      cases a with
      | nil => rfl
      | cons d t =>
        have : d ≠ '=' := fun e => h₁ (by rw [e]; rfl)
        have : d ≠ '>' := fun e => h₂ (by rw [e]; rfl)
        simp [ComposerPast, *]
    have q : ComposerShort v ('<' :: a) = False := rfl
    rw [p, q]
    simp only [ordered_relate, composerBoundRel]
    rcases Option.eq_none_or_eq_some (branchName (composerQualifiedBound composerDevBound a)) with
      hb | ⟨y, hb⟩ <;> simp [hb, upperEdge, lowerEdge, admitsAtOrAbove, admitsAtOrBelow]
  · have r := intersect_comparator (op := .eq) (a := a) affixes rfl
      fun c hm => sp c (by simp [hm])
    simp only [bound_equal] at r
    rw [r]
    simp only [ComposerPast, ComposerShort, ordered_relate, composerEqualRel]
    rcases Option.eq_none_or_eq_some (branchName (stripV (stripFlag a).1)) with
      hb | ⟨y, hb⟩ <;> simp [hb, upperEdge, lowerEdge, admitsAtOrAbove, admitsAtOrBelow]
  · have split : splitComparator ('=' :: a) = some (.eq, a) := by
      cases a with
      | nil => rfl
      | cons d t =>
        have : d ≠ '=' := fun e => h₁ (by rw [e]; rfl)
        simp [splitComparator, this]
    have r := intersect_comparator affixes split fun c hm => sp c (by simp [hm])
    simp only [bound_equal] at r
    rw [r]
    have p : ComposerPast v ('=' :: a) =
        ComposerOrdered (composerEqualRel v a) (· = .gt) := by
      cases a with
      | nil => rfl
      | cons d t =>
        have : d ≠ '=' := fun e => h₁ (by rw [e]; rfl)
        simp [ComposerPast, this]
    have q : ComposerShort v ('=' :: a) =
        ComposerOrdered (composerEqualRel v a) (· = .lt) := by
      cases a with
      | nil => rfl
      | cons d t =>
        have : d ≠ '=' := fun e => h₁ (by rw [e]; rfl)
        simp [ComposerShort, this]
    rw [p, q]
    simp only [ordered_relate, composerEqualRel]
    rcases Option.eq_none_or_eq_some (branchName (stripV (stripFlag a).1)) with
      hb | ⟨y, hb⟩ <;> simp [hb, upperEdge, lowerEdge, admitsAtOrAbove, admitsAtOrBelow]

theorem not_past_short (v s : Str) (p : ComposerPast v s) (q : ComposerShort v s) : False := by
  unfold ComposerPast at p
  unfold ComposerShort at q
  split at p <;> split at q <;> simp_all [ComposerOrdered] <;> subst_vars <;>
    simp_all []

theorem orGapBranches_branches {a b : Str} {r : List Str} (h : ∀ w ∈ a :: b :: r, Word w) :
    orGapBranches (union (a :: b :: r)) = some ((a :: b :: r).filterMap branchBound) := by
  have framed : ∀ x ∈ a :: b :: r, Framed x ∧ x ≠ [] :=
    fun x hx => ⟨framed_word (h x hx), word_ne_nil (h x hx)⟩
  have full := framed_union (bs := a :: b :: r) (by simp) framed
  have pipe : (union (a :: b :: r)).contains '|' = true := by
    rw [List.contains_iff_mem, union_cons]
    simp
  have branches := splitOr_union (bs := a :: b :: r) (by simp) framed fun y hy c hc =>
    (word_chars (h y hy) c hc).2.2.2.1
  have noBlank : hasBlankBranch (splitOr (union (a :: b :: r))) = false := by
    rw [hasBlankBranch, List.any_eq_false]
    intro y hy
    have : trim y ∈ a :: b :: r := by
      have m := List.mem_map_of_mem (f := trim) hy
      rwa [branches] at m
    simp [(framed _ this).2]
  unfold orGapBranches
  simp only [stripReferences_framed full.1, pipe, noBlank, Bool.not_true, Bool.false_eq_true,
    ite_false, Option.some.injEq]
  conv => rhs; rw [← branches, List.filterMap_map]
  rfl

theorem join_singletons (sep : Char) (ws : List Str) :
    (ws.map fun c => [c]).map (join sep) = ws := by
  induction ws with
  | nil => rfl
  | cons a l ih => rw [List.map_cons, List.map_cons, join_one, ih]

theorem any_filterMap_iff {α β : Type} (f : α → Option β) (p : β → Bool) (l : List α) :
    (l.filterMap f).any p = true ↔ ∃ a ∈ l, ∃ b, f a = some b ∧ p b = true := by
  rw [List.any_eq_true]
  constructor
  · rintro ⟨b, hb, hp⟩
    obtain ⟨a, ha, e⟩ := List.mem_filterMap.mp hb
    exact ⟨a, ha, b, e, hp⟩
  · rintro ⟨a, ha, b, e, hp⟩
    exact ⟨b, List.mem_filterMap.mpr ⟨a, ha, e⟩, hp⟩

/-! ## The documented forms -/

/-- A release read by `compare_versions`, against a candidate that starts with a number. -/
theorem compare_release {cs : List Str} (h : Release cs) {v : Str}
    (hv : (stripV v).head?.any Char.isDigit = true) :
    compareVersions v (composerRelease cs) =
      cmpKey (versionKey (stripV v)) ⟨cs.map natOf, [.close]⟩ := by
  have other : branchName (composerRelease cs) = none := by simpa using branch_release h []
  rw [compareVersions, rawCompare, release_stripV' h, branch_digit hv, other, key_release h]

theorem compare_release_dev {cs : List Str} (h : Release cs) {v : Str}
    (hv : (stripV v).head?.any Char.isDigit = true) :
    compareVersions v (composerRelease cs ++ ['-', 'd', 'e', 'v']) =
      cmpKey (versionKey (stripV v)) ⟨cs.map natOf, [.dev, .close]⟩ := by
  rw [compareVersions, rawCompare, release_stripV h, branch_digit hv, branch_release h,
    key_release_dev h]

/-- A word without a `v` or a flag is its own `composerStem`. -/
theorem composerStem_plain {op core : Str} (ho : IsOp op) (hc : IsCore core) :
    composerStem (op ++ core) = op ++ core := by
  have e : op ++ core = op ++ [] ++ core ++ [] := by simp
  have v : stripV (op ++ core) = op ++ core := by
    conv => lhs; rw [e]
    rw [stripV_parts ho (Or.inl rfl) hc]
    simp
  have flag : stem (op ++ core) = op ++ core := by
    conv => lhs; rw [e]
    rw [stem_parts ho (Or.inl rfl) hc (Or.inl rfl)]
    simp
  rw [composerStem_eq, v, flag, ite_eq_right (show ¬(op ++ core ≠ op ++ core ∧ _) from fun h => h.1 rfl),
    ite_self]

theorem release_word {op : Str} (ho : IsOp op) {cs : List Str} (h : Release cs) :
    Word (op ++ composerRelease cs) ∧
      composerStem (op ++ composerRelease cs) = op ++ composerRelease cs := by
  have e : op ++ composerRelease cs = op ++ [] ++ composerRelease cs ++ [] := by simp
  have w : Word (op ++ composerRelease cs) :=
    ⟨op, [], _, [], e, ho, Or.inl rfl, release_core h, Or.inl rfl⟩
  exact ⟨w, composerStem_plain ho (release_core h)⟩

theorem satisfies_operator (v : Str) {op : Str} (ho : IsOp op) {cs : List Str} (h : Release cs) :
    satisfies v (op ++ composerRelease cs) = true ↔
      ComposerInClause v (op ++ composerRelease cs) := by
  obtain ⟨w, s⟩ := release_word ho h
  rw [satisfies_word_iff v w, s]

theorem isOp_of {op : Str} (h : knownOperators.contains op = true) : IsOp op :=
  Or.inr (List.contains_iff_mem.mp h)

theorem qualified_release (plain : Str → Str) {cs : List Str} (h : Release cs) :
    composerQualifiedBound plain (composerRelease cs) = plain (composerRelease cs) := by
  have flag : stripFlag (composerRelease cs) = (composerRelease cs, none) :=
    stripFlag_none fun hc => by
      have := (release_coreChars h _ hc).1
      exact absurd this (by decide)
  unfold composerQualifiedBound
  simp only [flag, release_stripV' h, Option.bind_none]

theorem devBound_release {cs : List Str} (h : Release cs) :
    composerDevBound (composerRelease cs) = composerRelease cs ++ ['-', 'd', 'e', 'v'] := by
  obtain ⟨d, t, e, -⟩ := release_head h
  rw [composerDevBound, splitCore_release h]
  rw [ite_eq_left ⟨rfl, by rw [e]; exact List.cons_ne_nil _ _⟩]

theorem boundRel_release (v : Str) {cs : List Str} (h : Release cs) :
    composerBoundRel v (composerRelease cs) =
      relate (stripV v) (composerRelease cs ++ ['-', 'd', 'e', 'v']) := by
  rw [composerBoundRel, qualified_release _ h, devBound_release h]

theorem strictRel_release (v : Str) {cs : List Str} (h : Release cs) :
    composerStrictRel v (composerRelease cs) = relate (stripV v) (composerRelease cs) := by
  rw [composerStrictRel, qualified_release _ h]
  rfl

/-- A named branch sorts below every release. -/
theorem compare_named {v b : Str} (hv : branchName (stripV v) ≠ none)
    (hb : branchName (stripV b) = none) : compareVersions v b = .lt := by
  obtain ⟨x, hx⟩ := Option.ne_none_iff_exists'.mp hv
  rw [compareVersions, rawCompare, hx, hb]

theorem ordered_release (v : Str) {b : Str} (p : Ordering → Prop) (hs : stripV b = b)
    (hb : branchName b = none) :
    ComposerOrdered (relate (stripV v) b) p ↔
      branchName (stripV v) = none ∧ p (compareVersions v b) := by
  rw [ordered_relate]
  simp only [hb, true_and, compareVersions, hs]

theorem branch_plain {cs : List Str} (h : Release cs) :
    branchName (composerRelease cs) = none := by
  simpa using branch_release h []

theorem satisfies_gt (v : Str) {cs : List Str} (h : Release cs) :
    satisfies v ('>' :: composerRelease cs) = true ↔
      compareVersions v (composerRelease cs) = .gt := by
  have := satisfies_operator v (op := ['>']) (isOp_of (by decide)) h
  obtain ⟨d, t, e, hd⟩ := release_head h
  have ne : d ≠ '=' := fun x => by
    rw [x] at hd
    exact absurd hd (by decide)
  have shape : ComposerInClause v (['>'] ++ composerRelease cs) ↔
      ComposerOrdered (composerStrictRel v (composerRelease cs)) (· = .gt) := by
    rw [e]
    simp [ComposerInClause, ne]
  refine this.trans (shape.trans ?_)
  rw [strictRel_release v h, ordered_release v _ (release_stripV' h) (branch_plain h)]
  refine ⟨fun x => x.2, fun x => ⟨Classical.byContradiction fun named => ?_, x⟩⟩
  rw [compare_named named (by rw [release_stripV' h]; exact branch_plain h)] at x
  cases x

theorem satisfies_lt {v : Str} (hv : (stripV v).head?.any Char.isDigit = true) {cs : List Str}
    (h : Release cs) :
    satisfies v ('<' :: composerRelease cs) = true ↔
      compareVersions v (composerRelease cs ++ ['-', 'd', 'e', 'v']) = .lt := by
  have := satisfies_operator v (op := ['<']) (isOp_of (by decide)) h
  obtain ⟨d, t, e, hd⟩ := release_head h
  have ne : d ≠ '=' ∧ d ≠ '>' := by
    constructor <;> intro x <;> rw [x] at hd <;> exact absurd hd (by decide)
  have shape : ComposerInClause v (['<'] ++ composerRelease cs) ↔
      ComposerOrdered (composerBoundRel v (composerRelease cs)) (· = .lt) := by
    rw [e]
    simp [ComposerInClause, ne.1, ne.2]
  refine this.trans (shape.trans ?_)
  rw [boundRel_release v h, ordered_release v _ (release_stripV h _) (branch_release h _),
    branch_digit hv]
  exact and_iff_right rfl

theorem satisfies_ge (v : Str) {cs : List Str} (h : Release cs) :
    satisfies v (['>', '='] ++ composerRelease cs) = true ↔
      compareVersions v (composerRelease cs ++ ['-', 'd', 'e', 'v']) ≠ .lt := by
  refine (satisfies_operator v (op := ['>', '=']) (isOp_of (by decide)) h).trans ?_
  change ComposerOrdered (composerBoundRel v (composerRelease cs)) (· ≠ .lt) ↔ _
  rw [boundRel_release v h, ordered_release v _ (release_stripV h _) (branch_release h _)]
  refine ⟨fun x => x.2, fun x => ⟨Classical.byContradiction fun named => ?_, x⟩⟩
  exact x (compare_named named (by rw [release_stripV h]; exact branch_release h _))

theorem satisfies_le {v : Str} (hv : (stripV v).head?.any Char.isDigit = true) {cs : List Str}
    (h : Release cs) :
    satisfies v (['<', '='] ++ composerRelease cs) = true ↔
      compareVersions v (composerRelease cs) ≠ .gt := by
  refine (satisfies_operator v (op := ['<', '=']) (isOp_of (by decide)) h).trans ?_
  change ComposerOrdered (composerStrictRel v (composerRelease cs)) (· ≠ .gt) ↔ _
  rw [strictRel_release v h, ordered_release v _ (release_stripV' h) (branch_plain h),
    branch_digit hv]
  exact and_iff_right rfl

theorem satisfies_ne (v : Str) {cs : List Str} (h : Release cs) :
    satisfies v (['!', '='] ++ composerRelease cs) = true ↔
      compareVersions v (composerRelease cs) ≠ .eq := by
  refine (satisfies_operator v (op := ['!', '=']) (isOp_of (by decide)) h).trans ?_
  change ¬ComposerSame (composerStrictRel v (composerRelease cs)) ↔ _
  rw [strictRel_release v h]
  apply not_congr
  unfold ComposerSame relate compareVersions rawCompare
  rw [release_stripV' h, branch_plain h]
  cases branchName (stripV v) <;> simp

theorem stable_strip {v : Str} {version : List Str} (h : IsStableVersion v version) :
    stripV v = composerRelease version := by
  obtain ⟨hr, rfl | rfl⟩ := h
  · exact release_stripV' (release_of hr)
  · rfl

theorem stable_idem {v : Str} {version : List Str} (h : IsStableVersion v version) :
    stripV (stripV v) = stripV v := by
  rw [stable_strip h, release_stripV' (release_of h.1)]

theorem stable_numeric {v : Str} {version : List Str} (h : IsStableVersion v version) :
    ComposerStartsNumeric v := by
  have r := release_of h.1
  obtain ⟨d, t, e, hd⟩ := release_head r
  unfold ComposerStartsNumeric
  rw [stable_strip h, e]
  simpa using hd

theorem documented_strict : composerStrictComparators := by
  intro v bound hb
  have h := release_of hb
  exact ⟨fun _ => satisfies_gt v h, fun _ => by
    by_cases hv : (stripV v).head?.any Char.isDigit = true
    · simp only [hv, true_and]; exact satisfies_le hv h
    · refine iff_of_false ?_ (fun q => hv q.1)
      intro x
      have y := (satisfies_operator v (op := ['<', '=']) (isOp_of (by decide)) h).mp x
      change ComposerOrdered (composerStrictRel v (composerRelease bound)) (· ≠ .gt) at y
      rw [strictRel_release v h, ordered_release v _ (release_stripV' h) (branch_plain h)] at y
      have z := y.1
      unfold branchName at z
      simp [hv] at z, fun _ => satisfies_ne v h⟩

theorem stable_key (V P : List Nat) :
    cmpKey ⟨V, [.close]⟩ ⟨P, [.close]⟩ = padCmp compare 0 V P := by
  have : lexCmp cmpPart [.close] [.close] = .eq := by decide
  rw [cmpKey]
  dsimp only
  rw [this, Ordering.then_eq]

theorem stable_dev_lt (V P : List Nat) :
    cmpKey ⟨V, [.close]⟩ ⟨P, [.dev, .close]⟩ = .lt ↔ padCmp compare 0 V P = .lt := by
  have : lexCmp cmpPart [.close] [.dev, .close] = .gt := by decide
  rw [cmpKey]
  dsimp only
  rw [this]
  cases padCmp compare 0 V P <;> simp [Ordering.then]

/-- For a stable version a bound and its `-dev` form order alike. -/
theorem stable_dev_form {v : Str} {version cs : List Str} (hv : IsStableVersion v version)
    (h : Release cs) :
    (compareVersions v (composerRelease cs ++ ['-', 'd', 'e', 'v']) = .lt ↔
      compareVersions v (composerRelease cs) = .lt) := by
  rw [compare_release_dev h (stable_numeric hv), compare_release h (stable_numeric hv),
    stable_strip hv, key_release (release_of hv.1), stable_dev_lt, stable_key]

theorem satisfies_stable_ge {v : Str} {version cs : List Str} (hv : IsStableVersion v version)
    (h : Release cs) :
    satisfies v (['>', '='] ++ composerRelease cs) = true ↔
      compareVersions v (composerRelease cs) ≠ .lt :=
  (satisfies_ge v h).trans (not_congr (stable_dev_form hv h))

theorem satisfies_stable_lt {v : Str} {version cs : List Str} (hv : IsStableVersion v version)
    (h : Release cs) :
    satisfies v ('<' :: composerRelease cs) = true ↔
      compareVersions v (composerRelease cs) = .lt :=
  (satisfies_lt (stable_numeric hv) h).trans (stable_dev_form hv h)

theorem documented_dev_bound : composerDevBoundForm := by
  intro v bound hb
  have h := release_of hb
  refine ⟨fun _ => satisfies_ge v h, fun _ => ?_⟩
  by_cases hv : (stripV v).head?.any Char.isDigit = true
  · simp only [hv, true_and]; exact satisfies_lt hv h
  · refine iff_of_false ?_ (fun q => hv q.1)
    intro x
    have y := (satisfies_operator v (op := ['<']) (isOp_of (by decide)) h).mp x
    obtain ⟨d, t, e, hd⟩ := release_head h
    have ne : d ≠ '=' ∧ d ≠ '>' := by
      constructor <;> intro x <;> rw [x] at hd <;> exact absurd hd (by decide)
    have shape : ComposerInClause v (['<'] ++ composerRelease bound) ↔
        ComposerOrdered (composerBoundRel v (composerRelease bound)) (· = .lt) := by
      rw [e]
      simp [ComposerInClause, ne.1, ne.2]
    have y := shape.mp y
    rw [boundRel_release v h, ordered_release v _ (release_stripV h _) (branch_release h _)] at y
    have z := y.1
    unfold branchName at z
    simp [hv] at z

theorem documented_stable : composerStableComparators := by
  intro v version low high other hv hl hh ho
  have l := release_of hl
  have h := release_of hh
  have o := release_of ho
  have idem := stable_idem hv
  have wge : ∀ {cs}, Release cs → Word (['>', '='] ++ composerRelease cs) := fun r =>
    (release_word (isOp_of (by decide)) r).1
  have wlt : ∀ {cs}, Release cs → Word ('<' :: composerRelease cs) := fun r =>
    (release_word (op := ['<']) (isOp_of (by decide)) r).1
  have pair : Group [['>', '='] ++ composerRelease low, '<' :: composerRelease high] :=
    ⟨by simp, fun w hw => by
      rcases List.mem_cons.mp hw with rfl | hw
      · exact wge l
      · rw [List.mem_singleton] at hw
        exact hw ▸ wlt h⟩
  have single : Group [['>', '='] ++ composerRelease other] :=
    ⟨by simp, fun w hw => by rw [List.mem_singleton] at hw; exact hw ▸ wge o⟩
  have conj : ∀ sep : Char, sep = ' ' ∨ sep = ',' →
      (satisfies v (['>', '='] ++ composerRelease low ++ [sep, '<'] ++ composerRelease high)
          = true ↔
        ComposerBetween v (composerRelease low) (composerRelease high)) := by
    intro sep hs
    have e : ['>', '='] ++ composerRelease low ++ [sep, '<'] ++ composerRelease high =
        composerText sep [[['>', '='] ++ composerRelease low, '<' :: composerRelease high]] := by
      rw [composerText_eq, List.map_cons, List.map_nil, union_one, join_cons, join_one]
      simp
    rw [e, satisfies_text hs idem (by simp) fun g hg => by
      rw [List.mem_singleton] at hg
      exact hg ▸ pair]
    simp only [List.any_cons, List.any_nil, Bool.or_false, List.all_cons, List.all_nil,
      Bool.and_true, Bool.and_eq_true, satisfies_stable_ge hv l, satisfies_stable_lt hv h, ComposerBetween]
  dsimp only
  refine ⟨fun _ => satisfies_stable_ge hv l, fun _ => satisfies_stable_lt hv l, fun _ => conj ' ' (Or.inl rfl),
    fun _ => conj ',' (Or.inr rfl), fun _ => ?_⟩
  have e : ['>', '='] ++ composerRelease low ++ [' ', '<'] ++ composerRelease high ++
      [' ', '|', '|', ' ', '>', '='] ++ composerRelease other =
      composerText ' ' [[['>', '='] ++ composerRelease low, '<' :: composerRelease high],
        [['>', '='] ++ composerRelease other]] := by
    rw [composerText_eq, List.map_cons, List.map_cons, List.map_nil, union_cons, union_one,
      join_cons, join_one, join_one]
    simp
  rw [e, satisfies_text (Or.inl rfl) idem (by simp) fun g hg => by
    rcases List.mem_cons.mp hg with rfl | hg
    · exact pair
    · rw [List.mem_singleton] at hg
      exact hg ▸ single]
  simp only [List.any_cons, List.any_nil, Bool.or_false, List.all_cons, List.all_nil,
    Bool.and_true, Bool.or_eq_true, Bool.and_eq_true, satisfies_stable_ge hv l, satisfies_stable_lt hv h,
    satisfies_stable_ge hv o, ComposerBetween]

theorem dotted_release (a b c : Str) : dotted a b c = composerRelease [a, b, c] := by
  rw [release_cons, release_cons, release_one, dotted, List.append_assoc, List.cons_append]

theorem release3 {a b c : Str} (ha : Num a) (hb : Num b) (hc : Num c) : Release [a, b, c] :=
  ⟨by simp, fun x hx => by
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
    rcases hx with rfl | rfl | rfl <;> assumption⟩

theorem release2 {a b : Str} (ha : Num a) (hb : Num b) : Release [a, b] :=
  ⟨by simp, fun x hx => by
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
    rcases hx with rfl | rfl <;> assumption⟩

theorem release1 {a : Str} (ha : Num a) : Release [a] :=
  ⟨by simp, fun x hx => by rw [List.mem_singleton] at hx; exact hx ▸ ha⟩

theorem num_next {a n : Str} (_ha : IsComposerNumber a) (hn : isNumeric n = true)
    (_e : natOf n = natOf a + 1) : Num n :=
  hn

theorem num_zero : Num ['0'] := by
  unfold Num
  decide

theorem map_number {cs : List Str} (h : ∀ c ∈ cs, Num c) :
    cs.mapM parseNumber = some (cs.map natOf) := by
  induction cs with
  | nil => rfl
  | cons a l ih =>
    rw [List.mapM_cons, parse_num (h a (List.mem_cons_self ..)),
      ih fun x hx => h x (List.mem_cons_of_mem _ hx)]
    rfl

theorem numbers_release {cs : List Str} (h : Release cs) :
    composerNumbers (composerRelease cs) = some (cs.map natOf) := by
  rw [composerNumbers, composerSegments, release_split h, map_number h.2]

theorem series_operand_release {cs : List Str} (h : Release cs) :
    branchSeries (composerRelease cs) = none := by
  unfold branchSeries
  have b : stripBuild (composerRelease cs) = composerRelease cs := by
    simpa using strip_build_release h (rest := []) (by simp)
  obtain ⟨t, d, e, hd⟩ := release_last h
  rw [b, e, stripDev_last (digit_lower hd)]
  rfl

theorem operand_release {cs : List Str} (h : Release cs) :
    composerOperand (composerRelease cs) = some (cs.map natOf, (cs.map natOf).length,
      composerRelease cs ++ ['-', 'd', 'e', 'v']) := by
  have plus : '+' ∉ composerRelease cs := fun m => by
    have := (release_coreChars h _ m).2
    exact absurd this (by decide)
  unfold composerOperand
  rw [series_operand_release h]
  dsimp only
  rw [splitCore_release h]
  dsimp only
  rw [numbers_release h, Option.map_some, ite_eq_right plus]

theorem documented_caret : composerCaretForm := by
  intro v a b c n ha hb hc hn
  have na := num_of_component ha
  have nb := num_of_component hb
  have nc := num_of_component hc
  have r := release3 na nb nc
  have sat : satisfies v ('^' :: dotted a b c) = true ↔
      ComposerInCaret v (composerRelease [a, b, c]) := by
    rw [dotted_release]
    have := satisfies_operator v (op := ['^']) (isOp_of (by decide)) r
    simpa only [List.singleton_append, ComposerInClause, release_stripV' r] using this
  have key : ∀ x y z : Str, Num x → Num y → Num z → ComposerStartsNumeric v →
      compareVersions v (dotted x y z ++ ['-', 'd', 'e', 'v']) =
        cmpKey (versionKey (stripV v)) ⟨[natOf x, natOf y, natOf z], [.dev, .close]⟩ := by
    intro x y z hx hy hz sn
    rw [dotted_release, compare_release_dev (release3 hx hy hz) sn]
    rfl
  have inCaret : ∀ ceiling : List Nat,
      composerCaretCeiling [natOf a, natOf b, natOf c] = ceiling →
      (ComposerInCaret v (composerRelease [a, b, c]) ↔
        ComposerStartsNumeric v ∧
          cmpKey (versionKey (stripV v)) ⟨[natOf a, natOf b, natOf c], [.dev, .close]⟩ ≠ .lt ∧
          cmpKey (versionKey (stripV v)) ⟨ceiling, [.dev, .close]⟩ = .lt) := by
    intro ceiling e
    unfold ComposerInCaret
    rw [operand_release r]
    simp only [List.map_cons, List.map_nil, ComposerInRange, e, key_release_dev r]
  have zero : natOf ['0'] = 0 := by decide
  have between : ∀ (x y z : Str) (ceiling : List Nat), Num x → Num y → Num z →
      composerCaretCeiling [natOf a, natOf b, natOf c] = ceiling →
      (∀ k, cmpKey k ⟨[natOf x, natOf y, natOf z], [.dev, .close]⟩ =
        cmpKey k ⟨ceiling, [.dev, .close]⟩) →
      (ComposerInCaret v (composerRelease [a, b, c]) ↔
        ComposerStartsNumeric v ∧ ComposerBetween v (dotted a b c ++ ['-', 'd', 'e', 'v'])
          (dotted x y z ++ ['-', 'd', 'e', 'v'])) := by
    intro x y z ceiling hx hy hz e same
    rw [inCaret ceiling e]
    refine and_congr_right fun sn => ?_
    rw [ComposerBetween, key a b c na nb nc sn, key x y z hx hy hz sn, same]
  dsimp only
  refine ⟨fun h₁ e => fun _ => ?_, fun h₁ h₂ e => fun _ => ?_, fun h₁ h₂ e => fun _ => ?_⟩
  all_goals rw [sat]
  · refine between _ _ _ [natOf a + 1] (num_next ha hn e) num_zero num_zero
      (by simp [composerCaretCeiling, h₁]) fun k => ?_
    rw [e, zero, show [natOf a + 1, 0, 0] = [natOf a + 1] ++ List.replicate 2 0 from rfl,
      cmpKey_zeros]
  · refine between _ _ _ [0, natOf b + 1] na (num_next hb hn e) num_zero
      (by simp [composerCaretCeiling, h₁, h₂]) fun k => ?_
    rw [e, zero, h₁, show [0, natOf b + 1, 0] = [0, natOf b + 1] ++ List.replicate 1 0 from rfl,
      cmpKey_zeros]
  · refine between _ _ _ [0, 0, natOf c + 1] na nb (num_next hc hn e)
      (by simp [composerCaretCeiling, h₁, h₂]) fun k => ?_
    rw [e, h₁, h₂]

/-! ### Padded comparison of releases -/

theorem padCmp_cons (p : Nat) (ps V : List Nat) :
    padCmp compare 0 V (p :: ps) = (compare (V.headD 0) p).then (padCmp compare 0 V.tail ps) := by
  cases V with
  | nil => rw [padCmp_nil_left, padLeft, ← padCmp_nil_left]; rfl
  | cons x xs => rfl

theorem padCmp_nil_not_lt (V : List Nat) : padCmp compare 0 V [] ≠ .lt := by
  rw [padCmp_nil_right]
  induction V with
  | nil => decide
  | cons x xs ih =>
    rw [padRight]
    cases h : compare x 0 with
    | lt => exact absurd (Nat.compare_eq_lt.mp h) (Nat.not_lt_zero x)
    | eq => exact ih
    | gt => simp

theorem lt_cons (p : Nat) (ps V : List Nat) : padCmp compare 0 V (p :: ps) = .lt ↔
    V.headD 0 < p ∨ V.headD 0 = p ∧ padCmp compare 0 V.tail ps = .lt := by
  rw [padCmp_cons]
  generalize V.headD 0 = x
  cases h : compare x p with
  | lt => simp [Ordering.then, Nat.compare_eq_lt.mp h]
  | eq => simp [Ordering.then, Nat.compare_eq_eq.mp h]
  | gt =>
    have := Nat.compare_eq_gt.mp h
    simp only [Ordering.then, reduceCtorEq, false_iff]
    omega

theorem lt_nil (V : List Nat) : padCmp compare 0 V [] = .lt ↔ False :=
  iff_false_intro (padCmp_nil_not_lt V)

theorem stable_between {v : Str} {version lo hi : List Str} (hv : IsStableVersion v version)
    (l : Release lo) (h : Release hi) :
    ComposerBetween v (composerRelease lo) (composerRelease hi) ↔
      padCmp compare 0 (version.map natOf) (lo.map natOf) ≠ .lt ∧
        padCmp compare 0 (version.map natOf) (hi.map natOf) = .lt := by
  rw [ComposerBetween, compare_release l (stable_numeric hv), compare_release h (stable_numeric hv),
    stable_strip hv, key_release (release_of hv.1), stable_key, stable_key]

theorem digitChar_of_digit {c : Char} (h : c.isDigit = true) :
    Nat.digitChar (c.toNat - 48) = c := by
  have r := digit_range h
  have table : ∀ k, k < 10 → Nat.digitChar k = Char.ofNat (48 + k) := by decide
  rw [table _ (by omega), show 48 + (c.toNat - 48) = c.toNat by omega, Char.ofNat_toNat]

theorem natOf_snoc (s : Str) (c : Char) : natOf (s ++ [c]) = 10 * natOf s + (c.toNat - 48) := by
  rw [natOf, List.foldl_append]
  rfl

theorem natOf_pos {s : Str} (h : ∀ c ∈ s, c.isDigit = true) (ne : s ≠ [])
    (first : s.head? ≠ some '0') : 0 < natOf s := by
  have mono : ∀ (t : Str) (k : Nat), 0 < k →
      0 < t.foldl (fun n c => 10 * n + (c.toNat - '0'.toNat)) k := by
    intro t
    induction t with
    | nil => exact fun _ h => h
    | cons c cs ih =>
      exact fun k hk => ih _ (Nat.lt_of_lt_of_le (Nat.mul_pos (by decide) hk) (Nat.le_add_right ..))
  obtain ⟨c, cs, rfl⟩ := List.exists_cons_of_ne_nil ne
  have r := digit_range (h c (List.mem_cons_self ..))
  have nz : c.toNat ≠ 48 := fun e => first (by
    have : c = '0' := by rw [← Char.ofNat_toNat c, e]
    rw [this]
    rfl)
  have z : '0'.toNat = 48 := by decide
  rw [natOf, List.foldl_cons]
  exact mono cs _ (by omega)

theorem toDigits_natOf (k : Nat) : ∀ s : Str, s.length = k + 1 → (∀ c ∈ s, c.isDigit = true) →
    IsCanonicalNumber s → Nat.toDigits 10 (natOf s) = s := by
  induction k with
  | zero =>
    intro s hl hd _
    obtain ⟨c, rfl⟩ := List.length_eq_one_iff.mp hl
    have hc := hd c (List.mem_singleton_self _)
    have r := digit_range hc
    have e : natOf [c] = c.toNat - 48 := by simp [natOf]
    rw [e, Nat.toDigits_of_lt_base (by omega), digitChar_of_digit hc]
  | succ k ih =>
    intro s hl hd canonical
    have ne : s ≠ [] := by
      intro e
      rw [e] at hl
      cases hl
    obtain ⟨init, c, rfl⟩ : ∃ init c, s = init ++ [c] :=
      ⟨_, _, (List.dropLast_concat_getLast ne).symm⟩
    have hl' : init.length = k + 1 := by simpa using hl
    have ne' : init ≠ [] := by
      intro e
      rw [e] at hl'
      cases hl'
    have hd' : ∀ x ∈ init, x.isDigit = true := fun x hx => hd x (List.mem_append_left _ hx)
    have hc := hd c (List.mem_append_right _ (List.mem_singleton_self _))
    have first : init.head? ≠ some '0' := by
      obtain ⟨x, xs, rfl⟩ := List.exists_cons_of_ne_nil ne'
      rcases canonical with h | h
      · have := congrArg List.length h
        simp at this
      · exact h
    have pos := natOf_pos hd' ne' first
    have r := digit_range hc
    rw [natOf_snoc, Nat.toDigits_of_base_le (by omega) (by omega),
      show (10 * natOf init + (c.toNat - 48)) / 10 = natOf init by omega,
      show (10 * natOf init + (c.toNat - 48)) % 10 = c.toNat - 48 by omega,
      ih init hl' hd' (Or.inr first), digitChar_of_digit hc]

theorem canonical_eq {s t : Str} (hs : Num s) (ht : Num t) (cs : IsCanonicalNumber s)
    (ct : IsCanonicalNumber t) : s = t ↔ natOf s = natOf t := by
  refine ⟨fun h => by rw [h], fun h => ?_⟩
  have back : ∀ u : Str, Num u → IsCanonicalNumber u → Nat.toDigits 10 (natOf u) = u := by
    intro u hu cu
    have d := num_digits hu
    have len : u.length ≠ 0 := fun e => d.1 (List.length_eq_zero_iff.mp e)
    exact toDigits_natOf (u.length - 1) u (by omega) d.2 cu
  rw [← back s hs cs, ← back t ht ct, h]

theorem satisfies_tilde (v : Str) {cs : List Str} (h : Release cs) :
    satisfies v ('~' :: composerRelease cs) = true ↔ ComposerInTilde v (composerRelease cs) := by
  have := satisfies_operator v (op := ['~']) (isOp_of (by decide)) h
  simpa only [List.singleton_append, ComposerInClause, release_stripV' h] using this

theorem inTilde_release {v : Str} (sn : ComposerStartsNumeric v) {cs : List Str}
    (h : Release cs) :
    ComposerInTilde v (composerRelease cs) ↔
      cmpKey (versionKey (stripV v)) ⟨cs.map natOf, [.dev, .close]⟩ ≠ .lt ∧
        cmpKey (versionKey (stripV v))
          ⟨composerTildeCeiling (cs.map natOf) (cs.map natOf).length, [.dev, .close]⟩ = .lt := by
  have text : composerTildeText (composerRelease cs) = composerRelease cs := by
    obtain ⟨first, rest, e⟩ := List.exists_cons_of_ne_nil h.1
    have split := release_split h
    rw [e] at split
    have none_ : rest.getLast?.any Heuristic.isWildcard = false := by
      cases hl : rest.getLast? with
      | none => rfl
      | some x =>
        exact not_wildcard_num (h.2 x (e ▸ List.mem_cons_of_mem _ (List.mem_of_getLast? hl)))
    unfold composerTildeText composerSegments
    rw [e, split]
    simp [none_]
  unfold ComposerInTilde
  rw [text, operand_release h]
  simp only [ComposerInRange, sn, true_and, key_release_dev h]

theorem documented_tilde_minor : composerTildeMinorForm := by
  intro v version a b n hv ha hb hn e _
  have na := num_of_component ha
  have nb := num_of_component hb
  have nn := num_next ha hn e
  have r := release2 na nb
  have rv := release_of hv.1
  have zero : natOf ['0'] = 0 := by decide
  have ceiling : composerTildeCeiling ([a, b].map natOf) ([a, b].map natOf).length =
      [natOf a + 1] := rfl
  have pad : [natOf a + 1, 0] = [natOf a + 1] ++ List.replicate 1 0 := rfl
  rw [satisfies_tilde v r, stable_between hv r (release2 nn num_zero), inTilde_release (stable_numeric hv) r,
    ceiling, stable_strip hv, key_release rv]
  rw [ne_eq, ne_eq, stable_dev_lt, stable_dev_lt]
  simp only [List.map_cons, List.map_nil, e, zero]
  rw [pad, padCmp_zeros]

theorem documented_tilde_patch : composerTildePatchForm := by
  intro v version a b c n hv ha hb hc hn e _
  have na := num_of_component ha
  have nb := num_of_component hb
  have nc := num_of_component hc
  have nn := num_next hb hn e
  have r := release3 na nb nc
  have rv := release_of hv.1
  have zero : natOf ['0'] = 0 := by decide
  have ceiling : composerTildeCeiling ([a, b, c].map natOf) ([a, b, c].map natOf).length =
      [natOf a, natOf b + 1] := rfl
  have pad : [natOf a, natOf b + 1, 0] = [natOf a, natOf b + 1] ++ List.replicate 1 0 := rfl
  rw [dotted_release, dotted_release, satisfies_tilde v r,
    stable_between hv r (release3 na nn num_zero), inTilde_release (stable_numeric hv) r, ceiling,
    stable_strip hv, key_release rv]
  rw [ne_eq, ne_eq, stable_dev_lt, stable_dev_lt]
  simp only [List.map_cons, List.map_nil, e, zero]
  rw [pad, padCmp_zeros]

theorem dot_prefix {a x p q : Str} (ha : ∀ c ∈ a, c ≠ '.') (hx : ∀ c ∈ x, c ≠ '.') :
    a ++ '.' :: p <+: x ++ '.' :: q ↔ a = x ∧ p <+: q := by
  induction a generalizing x with
  | nil =>
    cases x with
    | nil => simp
    | cons d ds =>
      have := hx d (List.mem_cons_self ..)
      simp [Ne.symm this]
  | cons c cs ih =>
    cases x with
    | nil =>
      have := ha c (List.mem_cons_self ..)
      simp [this]
    | cons d ds =>
      rw [List.cons_append, List.cons_append, List.cons_prefix_cons,
        ih (fun y hy => ha y (List.mem_cons_of_mem _ hy))
          (fun y hy => hx y (List.mem_cons_of_mem _ hy)), List.cons.injEq, and_assoc]

theorem num_no_dot {s : Str} (h : Num s) : ∀ c ∈ s, c ≠ '.' := fun c hc e => by
  have := (num_digits h).2 c hc
  rw [e] at this
  exact absurd this (by decide)

theorem documented_wildcard : composerWildcardForm := by
  intro v version a b n hv ha hb hn e _
  have na := num_of_component ha
  have nb := num_of_component hb
  have nn := num_next hb hn e
  have r := release2 na nb
  have rv := release_of hv.1
  have text : composerRelease [a, b, ['*']] = a ++ '.' :: (b ++ ['.', '*']) := by
    rw [release_cons, release_cons, release_one]
  obtain ⟨d, t, ea, hd⟩ := release_head (release1 na)
  rw [release_one] at ea
  have core : IsCore (composerRelease [a, b, ['*']]) := by
    refine ⟨⟨d, t ++ '.' :: (b ++ ['.', '*']), by rw [text, ea]; rfl, Or.inl hd⟩, fun c hc => ?_⟩
    rw [text] at hc
    have digit : ∀ s, Num s → ∀ c ∈ s, isTok c = true := fun s hs c hc => by
      simp [isTok, Char.isAlphanum, (num_digits hs).2 c hc]
    simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hc
    rcases hc with hc | rfl | hc | rfl | rfl
    · exact digit a na c hc
    · rfl
    · exact digit b nb c hc
    · rfl
    · rfl
  have word : Word (composerRelease [a, b, ['*']]) :=
    ⟨[], [], _, [], by simp, Or.inl rfl, Or.inl rfl, core, Or.inl rfl⟩
  have stemmed : composerStem (composerRelease [a, b, ['*']]) = composerRelease [a, b, ['*']] := by
    exact composerStem_plain (op := []) (Or.inl rfl) core
  have segs : splitOnP (· == '.') (composerRelease [a, b, ['*']]) = [a, b, ['*']] := by
    have dot : ∀ s, Num s → ∀ c ∈ s, (c == '.') = false := fun s hs c hc =>
      beq_false_of_ne (num_no_dot hs c hc)
    rw [text, splitOnP_first (dot a na) (by rfl),
      show b ++ ['.', '*'] = b ++ '.' :: ['*'] from rfl, splitOnP_first (dot b nb) (by rfl)]
    rfl
  have plain : ComposerInClause v (composerRelease [a, b, ['*']]) ↔
      ComposerInWildcard v (composerRelease [a, b]) := by
    have start : composerRelease [a, b, ['*']] = d :: (t ++ '.' :: (b ++ ['.', '*'])) := by
      rw [text, ea]
      rfl
    have ne : d ≠ '^' ∧ d ≠ '~' ∧ d ≠ '>' ∧ d ≠ '<' ∧ d ≠ '!' ∧ d ≠ '=' := by
      refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> intro h <;> rw [h] at hd <;>
        exact absurd hd (by decide)
    have last : ([a, b, ['*']].getLast?.any Heuristic.isWildcard) = true := by rfl
    have kept : ([a, b, ['*']].reverse.dropWhile Heuristic.isWildcard).reverse = [a, b] := by
      have nw : Heuristic.isWildcard b = false := by
        rw [Bool.eq_false_iff]
        intro h
        simp only [Heuristic.isWildcard, Bool.or_eq_true, beq_iff_eq] at h
        have digits := (num_digits nb).2
        rcases h with (rfl | rfl) | rfl <;>
          exact absurd (digits _ (List.mem_singleton_self _)) (by decide)
      have star : Heuristic.isWildcard ['*'] = true := rfl
      simp [star, nw]
    have not_all : ¬(composerRelease [a, b, ['*']] = [] ∨
        (composerSegments (composerRelease [a, b, ['*']])).all Heuristic.isWildcard = true) := by
      rintro (h | h)
      · rw [start] at h
        cases h
      · rw [composerSegments, segs] at h
        have nw : Heuristic.isWildcard a = false := by
          rw [Bool.eq_false_iff]
          intro w
          simp only [Heuristic.isWildcard, Bool.or_eq_true, beq_iff_eq] at w
          have digits := (num_digits na).2
          rcases w with (rfl | rfl) | rfl <;>
            exact absurd (digits _ (List.mem_singleton_self _)) (by decide)
        rw [List.all_cons, nw] at h
        cases h
    have general : ∀ s : Str, s.head? = some d →
        (ComposerInClause v s ↔
          if s = [] ∨ Heuristic.isWildcard s = true then True
          else if (composerSegments (stripV s)).all Heuristic.isWildcard = true then
            ComposerOrdered (composerBoundRel v ['0', '.', '0', '.', '0', '.', '0']) (· ≠ .lt)
          else ComposerInPlain v s) := by
      intro s hs
      cases s with
      | nil => cases hs
      | cons c cs =>
        cases hs
        unfold ComposerInClause
        split <;> simp_all
    have single : ¬(composerRelease [a, b, ['*']] = [] ∨
        Heuristic.isWildcard (composerRelease [a, b, ['*']]) = true) :=
      fun h => h.elim (fun e => not_all (Or.inl e)) fun x =>
        not_all (Or.inr (wild_of_isWildcard x))
    have bare : stripV (composerRelease [a, b, ['*']]) = composerRelease [a, b, ['*']] := by
      rw [start]
      have other : d ≠ 'v' ∧ d ≠ 'V' := by
        refine ⟨?_, ?_⟩ <;> intro e <;> rw [e] at hd <;> exact absurd hd (by decide)
      exact stripV_cons_other other
    have segments : ¬(composerSegments (stripV (composerRelease [a, b, ['*']]))).all
        Heuristic.isWildcard = true := fun x => by
      rw [bare] at x
      exact not_all (Or.inr x)
    rw [general _ (by rw [start]; rfl), ite_eq_right single, ite_eq_right segments]
    unfold ComposerInPlain composerSegments
    rw [segs, last, kept]
    exact Iff.of_eq (ite_eq_left rfl)
  have numbers : composerNumbers (stripV (composerRelease [a, b])) = some [natOf a, natOf b] := by
    rw [release_stripV' r, numbers_release r]
    rfl
  have pad : [natOf a] ++ [natOf b + 1] = [natOf a, natOf b + 1] := rfl
  rw [satisfies_word_iff v word, stemmed, plain, stable_between hv r (release2 na nn)]
  unfold ComposerInWildcard
  rw [and_iff_right (stable_numeric hv), numbers, stable_strip hv, key_release rv]
  have last' : [natOf a, natOf b].getLast?.getD 0 = natOf b := rfl
  have init : [natOf a, natOf b].dropLast = [natOf a] := rfl
  dsimp only
  rw [last', init, pad, ne_eq, ne_eq, stable_dev_lt, stable_dev_lt]
  simp only [List.map_cons, List.map_nil, e]

theorem valid_core {cs : List Str} (h : Release cs) : hasValidCore (composerRelease cs) = true := by
  obtain ⟨d, t, e, -⟩ := release_head h
  have ne : (composerRelease cs).isEmpty = false := by rw [e]; rfl
  unfold hasValidCore
  rw [release_stripV' h, splitCore_release h]
  dsimp only
  rw [ne, numericSegments, release_split h, map_number h.2]
  rfl

theorem documented_exact : composerExactForm := by
  intro v version bound hv hb _ _
  have r := release_of hb
  have rv := release_of hv.1
  have word := (release_word (op := []) (Or.inl rfl) r).1
  have stemmed := (release_word (op := []) (Or.inl rfl) r).2
  rw [List.nil_append] at word stemmed
  obtain ⟨d, t, e, hd⟩ := release_head r
  have notWild : wild (composerRelease bound) = false := by
    obtain ⟨first, rest, split⟩ := List.exists_cons_of_ne_nil r.1
    rw [wild, release_split r, split, List.all_cons,
      not_wildcard_num (r.2 first (split ▸ List.mem_cons_self ..))]
    rfl
  have plain : ComposerInClause v (composerRelease bound) ↔
      ComposerInPlain v (composerRelease bound) := by
    have not_all : ¬(composerRelease bound = [] ∨
        (composerSegments (composerRelease bound)).all Heuristic.isWildcard = true) := by
      rintro (h | h)
      · rw [e] at h
        cases h
      · rw [composerSegments] at h
        rw [wild, h] at notWild
        cases notWild
    have general : ∀ s : Str, s.head? = some d →
        (ComposerInClause v s ↔
          if s = [] ∨ Heuristic.isWildcard s = true then True
          else if (composerSegments (stripV s)).all Heuristic.isWildcard = true then
            ComposerOrdered (composerBoundRel v ['0', '.', '0', '.', '0', '.', '0']) (· ≠ .lt)
          else ComposerInPlain v s) := by
      intro s hs
      have ne : d ≠ '^' ∧ d ≠ '~' ∧ d ≠ '>' ∧ d ≠ '<' ∧ d ≠ '!' ∧ d ≠ '=' := by
        refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> intro h <;> rw [h] at hd <;>
          exact absurd hd (by decide)
      cases s with
      | nil => cases hs
      | cons c cs =>
        cases hs
        unfold ComposerInClause
        split <;> simp_all
    have single : ¬(composerRelease bound = [] ∨
        Heuristic.isWildcard (composerRelease bound) = true) :=
      fun h => h.elim (fun x => not_all (Or.inl x)) fun x =>
        not_all (Or.inr (wild_of_isWildcard x))
    have segments : ¬(composerSegments (stripV (composerRelease bound))).all
        Heuristic.isWildcard = true := fun x => by
      rw [release_stripV' r] at x
      exact not_all (Or.inr x)
    rw [general _ (by rw [e]; rfl), ite_eq_right single, ite_eq_right segments]
  have last : (composerSegments (composerRelease bound)).getLast?.any Heuristic.isWildcard
      = false := by
    rw [composerSegments, release_split r]
    cases hl : bound.getLast? with
    | none => rfl
    | some x => exact not_wildcard_num (r.2 x (List.mem_of_getLast? hl))
  rw [satisfies_word_iff v word, stemmed, plain, ComposerInPlain, last]
  show _ ↔ compareVersions v (composerRelease bound) = .eq
  simp only [Bool.false_eq_true, ite_false, compareVersions, release_stripV' r, stable_idem hv]
  have valid : hasValidCore (stripV v) = true := by
    rw [stable_strip hv]
    exact valid_core rv
  rw [valid_core r, valid]
  simp only [true_and]
  exact ⟨fun h => h.elim (fun h => h ▸ rawCompare_refl _) id, .inr⟩

/-- Between releases an edge admits what the order says. -/
theorem admitsEdge_ordered {x b : Str} (hx : branchName x = none) (hb : branchName b = none) :
    admitsEdge x (.incl b) true = admitsAtOrBelow rawCompare x (.incl b) ∧
      admitsEdge x (.incl b) false = admitsAtOrAbove rawCompare x (.incl b) ∧
      admitsEdge x (.excl b) false = admitsAtOrAbove rawCompare x (.excl b) := by
  simp [admitsEdge, admitsAtOrBelow, admitsAtOrAbove, relate, rawCompare, hx, hb, Op.admits,
    Op.meets]

/-- The walker on `low - high`. -/
theorem satisfies_hyphen {v : Str} {lo hi : List Str} (l : Release lo) (h : Release hi)
    {lower upper : Edge}
    (bounds : hyphenBounds (composerRelease lo) (composerRelease hi) = some (lower, upper)) :
    satisfies v (composerRelease lo ++ [' ', '-', ' '] ++ composerRelease hi) =
      (admitsEdge (stripV v) lower true && admitsEdge (stripV v) upper false) := by
  revert bounds
  generalize ea : composerRelease lo = a
  generalize eb : composerRelease hi = b
  have plainChars : ∀ cs : List Str, Release cs → ∀ c ∈ composerRelease cs, Plain c ∧ c ≠ '@' := by
    intro cs r c hc
    have := plain_stemChars (op := []) (pre := []) (Or.inl rfl) (Or.inl rfl) (release_core r) c
      (by simpa using hc)
    exact this
  have pa := plainChars lo l
  have pb := plainChars hi h
  rw [ea] at pa
  rw [eb] at pb
  have na : a ≠ [] := by
    obtain ⟨d, t, e, -⟩ := release_head l
    rw [← ea, e]
    simp
  have nb : b ≠ [] := by
    obtain ⟨d, t, e, -⟩ := release_head h
    rw [← eb, e]
    simp
  have framedOf : ∀ s : Str, (∀ c ∈ s, Plain c ∧ c ≠ '@') → Framed s := fun s p =>
    ⟨fun c hc => Or.inl (p c hc).1, fun c hc => (p c (List.mem_of_head? hc)).1,
      fun c hc => (p c (List.mem_of_getLast? hc)).1⟩
  have framed : Framed (a ++ [' ', '-', ' '] ++ b) := by
    refine framed_append (framedOf a pa) (framedOf b pb) na nb fun c hc => ?_
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
    rcases hc with rfl | rfl | rfl
    · exact Or.inr (Or.inl rfl)
    · exact Or.inl (plain_of_range (by decide) (by decide) (by decide) (by decide) (by decide))
    · exact Or.inr (Or.inl rfl)
  have chars : ∀ c ∈ a ++ [' ', '-', ' '] ++ b,
      c ≠ '@' ∧ c ≠ '|' ∧ c ≠ ',' := by
    intro c hc
    simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hc
    rcases hc with (hc | rfl | rfl | rfl) | hc
    · exact ⟨(pa c hc).2, (pa c hc).1.2.2.2.1, (pa c hc).1.2.2.1⟩
    · decide
    · decide
    · decide
    · exact ⟨(pb c hc).2, (pb c hc).1.2.2.2.1, (pb c hc).1.2.2.1⟩
  have sv : stripV (a ++ [' ', '-', ' '] ++ b) = a ++ [' ', '-', ' '] ++ b := by
    rw [List.append_assoc, ← ea]
    exact release_stripV l _
  obtain ⟨y, affixes⟩ : ∃ y, stripAffixes (a ++ [' ', '-', ' '] ++ b) = some y := by
    refine Option.isSome_iff_exists.mp ?_
    have mem : ' ' ∈ a ++ [' ', '-', ' '] ++ b := by simp
    have flag : unflag (a ++ [' ', '-', ' '] ++ b) = a ++ [' ', '-', ' '] ++ b := by
      rw [unflag, stripFlag_none fun hc => (chars _ hc).1 rfl]
    refine stripAffixes_joined framed framed ?_ ?_ ?_ mem (Or.inl rfl)
    · rw [sv]
      simp [na]
    · rw [sv, flag]
    · simp [na]
  have pipe : (a ++ [' ', '-', ' '] ++ b).contains '|' = false := by
    rw [Bool.eq_false_iff]
    exact fun hc => (chars _ (List.contains_iff_mem.mp hc)).2.1 rfl
  have token : ∀ s : Str, (∀ c ∈ s, Plain c ∧ c ≠ '@') →
      (∀ c, s.getLast? = some c → (c == '>' || c == '<' || c == '=') = false) → Token s :=
    fun s p q => ⟨fun c hc => not_space_plain (p c hc).1, q⟩
  have lastOf : ∀ cs : List Str, Release cs → ∀ c, (composerRelease cs).getLast? = some c →
      (c == '>' || c == '<' || c == '=') = false := by
    intro cs r c hc
    have w := (release_word (op := []) (Or.inl rfl) r).1
    exact word_last w hc
  have ta : Token a := token a pa (ea ▸ lastOf lo l)
  have tb : Token b := token b pb (eb ▸ lastOf hi h)
  have joined : a ++ [' ', '-', ' '] ++ b = join ' ' [a, ['-'], b] := by
    rw [join_cons, join_cons, join_one]
    simp
  have wa : Word a := by
    have := (release_word (op := []) (Or.inl rfl) l).1
    rwa [List.nil_append, ea] at this
  have wb : Word b := by
    have := (release_word (op := []) (Or.inl rfl) h).1
    rwa [List.nil_append, eb] at this
  have kept : dropSpacedFlags (join ' ' [a, ['-'], b]) = join ' ' [a, ['-'], b] := by
    have e : join ' ' [a, ['-'], b] = a ++ ' ' :: (['-'] ++ ' ' :: b) := by
      rw [← joined]
      simp
    have dash : ∀ c ∈ ['-'], isTermSeparator c = false := by decide
    refine dropSpaced_terms fun t mem => ?_
    rw [e, terms, splitOnP_first (word_separator_free wa) (by decide),
      splitOnP_first dash (by decide), splitOnP_none (word_separator_free wb)] at mem
    have := (List.mem_filter.mp mem).1
    simp only [List.mem_cons, List.not_mem_nil, or_false] at this
    rcases this with rfl | rfl | rfl
    · exact word_not_operator wa
    · decide
    · exact word_not_operator wb
  have norm : normalizeAnd (a ++ [' ', '-', ' '] ++ b) = a ++ [' ', '-', ' '] ++ b := by
    rw [normalizeAnd, map_comma_id fun c hc => (chars c hc).2.2, joined, glueOps, kept]
    refine normalizeOps_tokens fun w hw => ?_
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hw
    rcases hw with rfl | rfl | rfl
    · exact ⟨ta, na⟩
    · refine ⟨⟨by decide, fun c hc => ?_⟩, by simp⟩
      cases hc
      rfl
    · exact ⟨tb, nb⟩
  have hwords : words (a ++ [' ', '-', ' '] ++ b) = [a, ['-'], b] := by
    have e : a ++ [' ', '-', ' '] ++ b = a ++ ' ' :: (['-'] ++ ' ' :: b) := by simp
    have dash : ∀ c ∈ ['-'], isSpace c = false := by decide
    rw [words, e, splitOnP_first ta.1 (by decide), splitOnP_first dash (by decide),
      splitOnP_none tb.1]
    simp [na, nb]
  unfold satisfies walk
  simp only [stripReferences_framed framed, pipe, Bool.false_eq_true, ite_false, affixes,
    trim_framed framed]
  unfold walkClauses
  rw [norm]
  have range : hyphenRange (a ++ [' ', '-', ' '] ++ b) =
      (hyphenBounds a b).map fun (lower, upper) => (lower, upper, []) := by
    unfold hyphenRange
    rw [hwords]
    rfl
  intro bounds
  rw [bounds] at range
  dsimp only
  rw [range]
  simp [admitLeaf]

theorem devForm_release {cs : List Str} (h : Release cs) :
    devForm (stripV (composerRelease cs)) = composerRelease cs ++ ['-', 'd', 'e', 'v'] := by
  rw [devForm_eq, release_stripV' h, devBound_release h]

theorem release_unflag {cs : List Str} (h : Release cs) :
    (stripFlag (composerRelease cs)).fst = composerRelease cs := by
  rw [stripFlag_none fun hc => by
    have := (release_coreChars h _ hc).1
    exact absurd this (by decide)]

theorem hyphen_full {lo hi : List Str} (l : Release lo) (h : Release hi) (len : 3 ≤ hi.length) :
    hyphenBounds (composerRelease lo) (composerRelease hi) =
      some (.incl (composerRelease lo ++ ['-', 'd', 'e', 'v']), .incl (composerRelease hi)) := by
  unfold hyphenBounds
  rw [valid_core l, valid_core h]
  have long : decide (3 ≤ (splitOnP (· == '.') (composerRelease hi)).length) = true := by
    rw [release_split h]
    exact decide_eq_true len
  simp only [Bool.and_self, Bool.not_true, Bool.false_eq_true, ite_false, release_unflag h,
    release_stripV' h, devForm_release l, splitCore_release h, long, Bool.or_true, ite_true]

theorem hyphen_partial {lo hi next : List Str} (l : Release lo) (h : Release hi)
    (len : ¬3 ≤ hi.length)
    (inc : (incrementLast (hi.map natOf)).map (fun ns => ns.map (Nat.toDigits 10)) = some next) :
    hyphenBounds (composerRelease lo) (composerRelease hi) =
      some (.incl (composerRelease lo ++ ['-', 'd', 'e', 'v']),
        .excl (composerRelease next ++ ['-', 'd', 'e', 'v'])) := by
  unfold hyphenBounds
  rw [valid_core l, valid_core h]
  have short : decide (3 ≤ (splitOnP (· == '.') (composerRelease hi)).length) = false := by
    rw [release_split h]
    exact decide_eq_false len
  have segment : incrementLastSegment (composerRelease hi) = some (composerRelease next) := by
    unfold incrementLastSegment
    rw [numericSegments, release_split h, map_number h.2, Option.bind_some]
    cases hi' : incrementLast (hi.map natOf) with
    | none => rw [hi'] at inc; cases inc
    | some ns =>
      rw [hi'] at inc
      simp only [Option.map_some, Option.some.injEq] at inc ⊢
      rw [joinSegments, inc]
      rfl
  simp only [Bool.and_self, Bool.not_true, Bool.false_eq_true, ite_false, release_unflag h, release_stripV' h,
    devForm_release l, splitCore_release h, short, Option.isSome_none, Bool.or_false, segment,
    Option.map_some]

theorem documented_hyphen : composerHyphenForm := by
  intro v version low hv hl
  have l := release_of hl
  have rv := release_of hv.1
  have zero : ∀ cs, Release cs → compareVersions v (composerRelease cs) =
      padCmp compare 0 (version.map natOf) (cs.map natOf) := fun cs r => by
    rw [compare_release r (stable_numeric hv), stable_strip hv, key_release rv, stable_key]
  have digit : branchName (stripV v) = none := branch_digit (stable_numeric hv)
  have lower : admitsEdge (stripV v)
      (.incl (composerRelease low ++ ['-', 'd', 'e', 'v'])) true = true ↔
      compareVersions v (composerRelease low) ≠ .lt := by
    have e : rawCompare (stripV v) (composerRelease low ++ ['-', 'd', 'e', 'v']) =
        compareVersions v (composerRelease low ++ ['-', 'd', 'e', 'v']) := by
      rw [compareVersions, release_stripV l]
    rw [(admitsEdge_ordered digit (branch_release l _)).1, admitsAtOrBelow, e, bne_iff_ne]
    exact not_congr (stable_dev_form hv l)
  have excl : ∀ next, Release next →
      (admitsEdge (stripV v)
          (.excl (composerRelease next ++ ['-', 'd', 'e', 'v'])) false = true ↔
        padCmp compare 0 (version.map natOf) (next.map natOf) = .lt) := fun next r => by
    have e : rawCompare (stripV v) (composerRelease next ++ ['-', 'd', 'e', 'v']) =
        compareVersions v (composerRelease next ++ ['-', 'd', 'e', 'v']) := by
      rw [compareVersions, release_stripV r]
    rw [(admitsEdge_ordered digit (branch_release r _)).2.2, admitsAtOrAbove, e,
      compare_release_dev r (stable_numeric hv), stable_strip hv, key_release rv, beq_iff_eq,
      stable_dev_lt]
  have partial_ : ∀ high next bound : List Str, Release high → ¬3 ≤ high.length → Release next →
      (incrementLast (high.map natOf)).map (fun ns => ns.map (Nat.toDigits 10)) = some next →
      Release bound → bound.map natOf = next.map natOf →
      (satisfies v (composerRelease low ++ [' ', '-', ' '] ++ composerRelease high) = true ↔
        ComposerBetween v (composerRelease low) (composerRelease bound)) := by
    intro high next bound h len nx inc rb same
    rw [satisfies_hyphen l h (hyphen_partial l h len inc), Bool.and_eq_true, excl next nx,
      lower, ComposerBetween, zero bound rb,
      same]
  dsimp only
  refine ⟨fun high hh len _ => ?_, fun x n hx hn e _ => ?_, fun x y n hx hy hn e _ => ?_⟩
  · have h := release_of hh
    rw [satisfies_hyphen l h (hyphen_full l h len), Bool.and_eq_true, lower,
      (admitsEdge_ordered digit (branch_plain h)).2.1, admitsAtOrAbove]
    simp only [compareVersions, release_stripV' h, bne_iff_ne]
  · have nxv := num_of_component hx
    have digits := num_toDigits (natOf x + 1)
    refine partial_ [x] [Nat.toDigits 10 (natOf x + 1)] [n] (release1 nxv) (by simp)
      (release1 digits.1) ?_ (release1 (num_next hx hn e)) (by simp [digits.2, e]) |>.trans
      (by rw [release_one])
    simp [incrementLast]
  · have nxv := num_of_component hx
    have nyv := num_of_component hy
    have dy := num_toDigits (natOf y + 1)
    have dx := num_toDigits (natOf x)
    refine partial_ [x, y] [Nat.toDigits 10 (natOf x), Nat.toDigits 10 (natOf y + 1)] [x, n]
      (release2 nxv nyv) (by simp) (release2 dx.1 dy.1) ?_
      (release2 nxv (num_next hy hn e)) (by simp [dx.2, dy.2, e])
    simp [incrementLast]

theorem unflagTerm_none {t : Str} (h : '@' ∉ t) : unflagTerm t = t := by
  simp [unflagTerm, stripFlag_none h]

theorem stripFlagsFrom_none {token text : Str} (ht : '@' ∉ token) (hs : '@' ∉ text) :
    stripFlagsFrom token text = token.reverse ++ text := by
  induction text generalizing token with
  | nil =>
    rw [stripFlagsFrom, unflagTerm_none (by simpa using ht), List.append_nil]
  | cons c cs ih =>
    have hc : '@' ≠ c := fun e => hs (e ▸ List.mem_cons_self ..)
    have hcs : '@' ∉ cs := fun m => hs (List.mem_cons_of_mem _ m)
    rw [stripFlagsFrom]
    split
    · rw [unflagTerm_none (by simpa using ht), ih (token := []) (by simp) hcs]
      rfl
    · rw [ih (by simp [ht, hc]) hcs]
      simp

theorem stripFlagsFrom_term {token text : Str}
    (h : ∀ c ∈ text, isTermSeparator c = false) :
    stripFlagsFrom token text = unflagTerm (token.reverse ++ text) := by
  induction text generalizing token with
  | nil => rw [stripFlagsFrom, List.append_nil]
  | cons c cs ih =>
    rw [stripFlagsFrom, h c (List.mem_cons_self ..)]
    simp only [Bool.false_eq_true, ite_false]
    rw [ih fun x hx => h x (List.mem_cons_of_mem _ hx)]
    simp

theorem mem_normalizeOps {c : Char} {s : Str} {skip : Bool} (h : c ∈ normalizeOps skip s) :
    c ∈ s := by
  induction s generalizing skip with
  | nil => exact h
  | cons d ds ih =>
    rw [normalizeOps] at h
    split at h
    · exact List.mem_cons_of_mem _ (ih h)
    rcases List.mem_cons.mp h with rfl | h
    · exact List.mem_cons_self ..
    · exact List.mem_cons_of_mem _ (ih h)

theorem normalizeOps_spaceless {s : Str} (h : ∀ c ∈ s, isSpace c = false) :
    normalizeOps false s = s := by
  have := normalizeOps_nospace h false (by simp) []
  simpa [normalizeOps] using this

theorem normalizeOps_unspaced {s : Str} (h : ∀ c ∈ s, (c == '>' || c == '<' || c == '=') = false) :
    normalizeOps false s = s := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    rw [normalizeOps, h c (List.mem_cons_self ..)]
    simp only [Bool.false_and, Bool.false_eq_true, ite_false]
    rw [ih fun x hx => h x (List.mem_cons_of_mem _ hx)]

theorem stripFlagsFrom_split {token text rest : Str} {sep : Char}
    (h : ∀ c ∈ text, isTermSeparator c = false) (hs : isTermSeparator sep = true) :
    stripFlagsFrom token (text ++ sep :: rest) =
      unflagTerm (token.reverse ++ text) ++ sep :: stripFlagsFrom [] rest := by
  induction text generalizing token with
  | nil => simp [stripFlagsFrom, hs]
  | cons c cs ih =>
    rw [List.cons_append, stripFlagsFrom, h c (List.mem_cons_self ..)]
    simp only [Bool.false_eq_true, ite_false]
    rw [ih fun x hx => h x (List.mem_cons_of_mem _ hx)]
    simp

theorem dropSpacedFrom_noflag {token text : Str} (after : Bool) (ht : '@' ∉ token)
    (hs : '@' ∉ text) : dropSpacedFrom after token text = token.reverse ++ text := by
  have term : ∀ (after : Bool) (t : Str), '@' ∉ t → dropSpacedTerm after t.reverse = t.reverse := by
    intro after t h
    rw [dropSpacedTerm, stripFlag_none (by simpa using h)]
  induction text generalizing after token with
  | nil => rw [dropSpacedFrom, term after token ht, List.append_nil]
  | cons c cs ih =>
    have hc : '@' ≠ c := fun e => hs (e ▸ List.mem_cons_self ..)
    have hcs : '@' ∉ cs := fun m => hs (List.mem_cons_of_mem _ m)
    rw [dropSpacedFrom]
    split
    · rw [term after token ht, ih _ (token := []) (by simp) hcs]
      rfl
    · rw [ih after (by simp [ht, hc]) hcs]
      simp

theorem dropSpaced_noflag {s : Str} (h : '@' ∉ s) : dropSpacedFlags s = s := by
  rw [dropSpacedFlags, dropSpacedFrom_noflag false (by simp) h]
  rfl

theorem dropSpaced_whole {s : Str} (h : ∀ c ∈ s, isTermSeparator c = false) :
    dropSpacedFlags s = s := by
  have := dropSpacedFrom_token h false [] []
  rw [List.append_nil] at this
  rw [dropSpacedFlags, this, List.append_nil, dropSpacedFrom, List.reverse_reverse,
    dropSpacedTerm_false]

/-- A `@flag` branch beside a caret admits every version. -/
theorem flag_branch {a b c flag : Str} (v : Str) (ha : IsComponent a) (hb : IsComponent b)
    (hc : IsComponent c) (hf : (parseStability flag).isSome = true) :
    satisfies v ('^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag) = true ∧
      Composer.upToDate ('^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag) v = true := by
  have rel := release3 (ha.1) (hb.1) (hc.1)
  have caret : Word ('^' :: dotted a b c) := by
    rw [dotted_release]
    exact (release_word (op := ['^']) (isOp_of (by decide)) rel).1
  have atPlain : Plain '@' :=
    plain_of_range (by decide) (by decide) (by decide) (by decide) (by decide)
  have flagPlain : ∀ x ∈ '@' :: flag, Plain x := by
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact atPlain
    · exact plain_alpha (flag_alpha hf x hx)
  have lone : Framed ('@' :: flag) :=
    ⟨fun x hx => Or.inl (flagPlain x hx), fun x hx => flagPlain x (List.mem_of_head? hx),
      fun x hx => flagPlain x (List.mem_of_getLast? hx)⟩
  have caretChars := word_chars caret
  have first : Framed ('^' :: dotted a b c) :=
    ⟨fun x hx => Or.inl (caretChars x hx), fun x hx => caretChars x (List.mem_of_head? hx),
      fun x hx => caretChars x (List.mem_of_getLast? hx)⟩
  have text : '^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag =
      union ['^' :: dotted a b c, '@' :: flag] := by
    rw [union_cons, union_one]
    simp
  have hash : ∀ x ∈ '^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag,
      x ≠ '#' ∧ (x == '>' || x == '<' || x == '=') = false := by
    intro x hx
    have of : Plain x ∨ x = ' ' ∨ x = '|' := by
      simp only [List.mem_append] at hx
      rcases hx with (hx | hx) | hx
      · exact Or.inl (caretChars x hx)
      · simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
        rcases hx with rfl | rfl | rfl | rfl | rfl
        · exact Or.inr (Or.inl rfl)
        · exact Or.inr (Or.inr rfl)
        · exact Or.inr (Or.inr rfl)
        · exact Or.inr (Or.inl rfl)
        · exact Or.inl atPlain
      · exact Or.inl (flagPlain x (List.mem_cons_of_mem _ hx))
    have digits : ∀ y ∈ '^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag,
        y ≠ '>' ∧ y ≠ '<' ∧ y ≠ '=' := by
      intro y hy
      have num : ∀ s : Str, IsComponent s → y ∈ s → y ≠ '>' ∧ y ≠ '<' ∧ y ≠ '=' := by
        intro s hs hm
        have d := (num_digits (hs.1)).2 y hm
        refine ⟨?_, ?_, ?_⟩ <;> intro e <;> rw [e] at d <;> exact absurd d (by decide)
      simp only [dotted, List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hy
      rcases hy with ((rfl | (h | h | h) | h | h) | h) | h
      · decide
      · exact num a ha h
      · subst h; decide
      · exact num b hb h
      · subst h; decide
      · exact num c hc h
      · rcases h with rfl | rfl | rfl | rfl | rfl <;> decide
      · have al := flag_alpha hf y h
        refine ⟨?_, ?_, ?_⟩ <;> intro e <;> rw [e] at al <;> exact absurd al (by decide)
    refine ⟨?_, ?_⟩
    · rcases of with p | rfl | rfl
      · exact p.2.2.2.2
      · decide
      · decide
    · obtain ⟨h₁, h₂, h₃⟩ := digits x hx
      simp [h₁, h₂, h₃]
  have refs := stripReferences_plain fun x hx => (hash x hx).1
  have pipe : ('^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag).contains '|' = true :=
    List.contains_iff_mem.mpr (by simp)
  have bare : stripAffixes ('@' :: flag) = none := by
    have t : trim ('@' :: flag) = '@' :: flag := trim_framed lone
    have cut : (stripFlag ('@' :: flag)).1 = [] := stripFlag_flag (p := []) hf
    have cmp : parseComparator ('@' :: flag) = none := by
      simp [parseComparator, splitComparator]
    have step : stripAffixes ('@' :: flag) =
        if (parseComparator ('@' :: flag)).isSome then some ('@' :: flag)
        else if (trim (stripFlag ('@' :: flag)).1).isEmpty ||
            ('@' :: flag == '@' :: flag &&
              Heuristic.isWildcard (trim (stripFlag ('@' :: flag)).1)) then
          none
        else if (splitOnP (· == '.') (trim (stripFlag ('@' :: flag)).1)).all
            Heuristic.isWildcard then
          some anyNumericVersion
        else some (trim (stripFlag ('@' :: flag)).1) := by
      unfold stripAffixes
      rw [t]
      rfl
    rw [step, cmp, cut]
    rfl
  have admits : ∀ w, satisfies w ('^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag) = true := by
    intro w
    have split := splitOr_union (bs := ['^' :: dotted a b c, '@' :: flag]) (by simp)
      (fun x hx => by
        simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
        rcases hx with rfl | rfl
        · exact ⟨first, by simp⟩
        · exact ⟨lone, by simp⟩)
      (fun x hx y hy => by
        simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
        rcases hx with rfl | rfl
        · exact (caretChars y hy).2.2.2.1
        · exact (flagPlain y hy).2.2.2.1)
    rw [← text] at split
    have blank : ∀ l : List Str, hasBlankBranch l = (l.map trim).any List.isEmpty := by
      intro l
      simp [hasBlankBranch, List.any_map, Function.comp_def]
    have branches : ∀ (l : List Str) (f : Str → Bool),
        (l.any fun x => f (trim x)) = (l.map trim).any f := by
      intro l f
      simp [List.any_map, Function.comp_def]
    unfold satisfies walk
    simp only [refs, pipe, ite_true]
    rw [blank, branches _ (walkBranch admitLeaf (stripV w)), split]
    have second : walkBranch admitLeaf (stripV w) ('@' :: flag) = true := by
      unfold walkBranch
      simp only [stripReferences_framed lone, bare]
      rfl
    simp [second]
  refine ⟨admits v, ?_⟩
  have keep : stripVersionFlags ('^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag) =
      '^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag := by
    have sep : ∀ x, Plain x → isTermSeparator x = false := fun x p => by
      simp [isTermSeparator, not_space_plain p, p.2.2.1, p.2.2.2.1]
    have caretAt : '@' ∉ '^' :: dotted a b c := by
      intro m
      rw [dotted_release] at m
      simp only [List.mem_cons] at m
      rcases m with m | m
      · exact absurd m (by decide)
      · exact (release_coreChars rel _ m).1 |> fun h => absurd h (by decide)
    have loneFlag : unflagTerm ('@' :: flag) = '@' :: flag := by
      have cut : (stripFlag ('@' :: flag)).1 = [] := stripFlag_flag (p := []) hf
      unfold unflagTerm
      split
      · next version _ e =>
        rw [e] at cut
        simp only at cut
        simp [cut]
      · rfl
    have shape : '^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag =
        ('^' :: dotted a b c) ++ ' ' :: ([] ++ '|' :: ([] ++ '|' :: ([] ++ ' ' :: ('@' :: flag)))) := by
      simp
    have kept : dropSpacedFlags ('^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag) =
        '^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag := by
      refine dropSpaced_terms fun t mem => ?_
      have e : '^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag =
          ('^' :: dotted a b c) ++ ' ' :: '|' :: '|' :: ' ' :: ('@' :: flag) := by simp
      rw [e, terms, splitOnP_first (fun x hx => sep x (caretChars x hx)) (by decide),
        splitOnP_cons_sep (by decide), splitOnP_cons_sep (by decide),
        splitOnP_cons_sep (by decide),
        splitOnP_none (fun x hx => sep x (flagPlain x hx))] at mem
      have := (List.mem_filter.mp mem).1
      simp only [List.mem_cons, List.not_mem_nil, or_false] at this
      have nonempty : dotted a b c ≠ [] := by
        rw [dotted_release]
        obtain ⟨d, t, e, -⟩ := release_head rel
        rw [e]
        simp
      rcases this with rfl | rfl | rfl | rfl | rfl <;> simp [spacedOperators, nonempty]
    rw [stripVersionFlags, glueOps, kept, normalizeOps_unspaced fun x hx => (hash x hx).2]
    conv => lhs; rw [shape]
    rw [stripFlagsFrom_split (fun x hx => sep x (caretChars x hx)) (by decide),
      stripFlagsFrom_split (by simp) (by decide), stripFlagsFrom_split (by simp) (by decide),
      stripFlagsFrom_split (by simp) (by decide),
      stripFlagsFrom_term (fun x hx => sep x (flagPlain x hx))]
    simp only [List.reverse_nil, List.nil_append, List.append_nil]
    rw [unflagTerm_none (by simpa using caretAt), loneFlag]
    have empty : unflagTerm [] = [] := by decide
    rw [empty]
    simp
  have compound : Heuristic.caretAdmits .leftmostNonZero v
      ('^' :: dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag) = none := by
    obtain ⟨d, t, e, hd⟩ := release_head rel
    rw [← dotted_release] at e
    have head : isSpace d = false := not_space_plain (plain_digit hd)
    simp only [List.cons_append, Heuristic.caretAdmits]
    have body : (dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag).dropWhile isSpace =
        dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag := by
      rw [e]
      simp [head]
    have mem : (dotted a b c ++ [' ', '|', '|', ' ', '@'] ++ flag).any Heuristic.isCompoundChar = true :=
      List.any_eq_true.mpr ⟨'|', by simp, by decide⟩
    simp only [body, mem, ite_true]
  rw [Composer.upToDate, keep, Heuristic.upToDate, compound, Option.getD_none, admits v,
    Bool.true_or]

theorem upToDate_flag : Deps.Spec.composerUpToDate := by
  constructor
  · intro r latest h
    have same : stripVersionFlags r = normalizeOps false r := by
      rw [stripVersionFlags, glueOps, dropSpaced_noflag h,
        stripFlagsFrom_none (by simp) fun m => h (mem_normalizeOps m)]
      rfl
    rw [Composer.upToDate, same]
  constructor
  · intro operand flag latest plainOperand hf
    have term : ∀ x ∈ '^' :: operand, isTermSeparator x = false ∧ x ≠ '@' := by
      intro x hx
      rcases List.mem_cons.mp hx with rfl | hx
      · decide
      obtain ⟨h₁, h₂, h₃, h₄⟩ := plainOperand x hx
      exact ⟨by simp [isTermSeparator, h₁, h₂, h₃], h₄⟩
    have flagTerm : ∀ x ∈ flag, isTermSeparator x = false := by
      intro x hx
      have p := plain_alpha (flag_alpha hf x hx)
      simp [isTermSeparator, not_space_plain p, p.2.2.1, p.2.2.2.1]
    have noFlag : '@' ∉ '^' :: operand := fun m => (term _ m).2 rfl
    have spaceless : ∀ x ∈ '^' :: operand, isSpace x = false := by
      intro x hx
      have h := (term x hx).1
      simp only [isTermSeparator, Bool.or_eq_false_iff] at h
      exact h.1.1
    have plain : stripVersionFlags ('^' :: operand) = '^' :: operand := by
      rw [stripVersionFlags, glueOps, dropSpaced_noflag noFlag, normalizeOps_spaceless spaceless,
        stripFlagsFrom_none (by simp) noFlag]
      rfl
    have flagged : stripVersionFlags ('^' :: operand ++ '@' :: flag) =
        '^' :: operand := by
      have all : ∀ x ∈ '^' :: operand ++ '@' :: flag, isTermSeparator x = false := by
        intro x hx
        rcases List.mem_append.mp hx with hx | hx
        · exact (term x hx).1
        rcases List.mem_cons.mp hx with rfl | hx
        · decide
        · exact flagTerm x hx
      have split : (stripFlag ('^' :: operand ++ '@' :: flag)).1 = '^' :: operand :=
        stripFlag_flag hf
      obtain ⟨floor, found⟩ :
          ∃ floor, (stripFlag ('^' :: operand ++ '@' :: flag)).2 = some floor := by
        cases e : (stripFlag ('^' :: operand ++ '@' :: flag)).2 with
        | some floor => exact ⟨floor, rfl⟩
        | none =>
          have keep : (stripFlag ('^' :: operand ++ '@' :: flag)).1 =
              '^' :: operand ++ '@' :: flag := by
            unfold stripFlag at e ⊢
            dsimp only at e ⊢
            split at e
            · next h => rw [ite_eq_left h]
            next h =>
            rw [ite_eq_right h]
            split at e
            · cases e
            · next none_ => simp only
          rw [split] at keep
          have := congrArg List.length keep
          simp at this
      have id_ : normalizeOps false ('^' :: operand ++ '@' :: flag) =
          '^' :: operand ++ '@' :: flag := by
        refine normalizeOps_spaceless fun x hx => ?_
        have h := all x hx
        simp only [isTermSeparator, Bool.or_eq_false_iff] at h
        exact h.1.1
      rw [stripVersionFlags, glueOps, dropSpaced_whole all, id_, stripFlagsFrom_term all,
        List.reverse_nil, List.nil_append,
        unflagTerm]
      have pair : stripFlag ('^' :: operand ++ '@' :: flag) =
          ('^' :: operand, some floor) := Prod.ext split found
      rw [pair]
      rfl
    rw [Composer.upToDate, Composer.upToDate, flagged, plain]
  · intro a b c flag v ha hb hc hf
    exact flag_branch v ha hb hc hf

theorem split_dotted {l : List Str} (ne : l ≠ []) (free : ∀ s ∈ l, ∀ c ∈ s, (c == '.') = false) :
    splitOnP (· == '.') (List.intercalate ['.'] l) = l := by
  induction l with
  | nil => exact absurd rfl ne
  | cons a l ih =>
    have ha := free a (List.mem_cons_self ..)
    cases l with
    | nil => rw [List.intercalate_singleton]; exact splitOnP_none ha
    | cons b r =>
      rw [List.intercalate_cons_cons, List.append_assoc, List.singleton_append,
        splitOnP_first ha (by rfl),
        ih (by simp) fun s hs => free s (List.mem_cons_of_mem _ hs)]

theorem mem_dotted {c : Char} {l : List Str} (h : c ∈ List.intercalate ['.'] l) :
    c = '.' ∨ ∃ s ∈ l, c ∈ s := by
  induction l with
  | nil => simp [List.intercalate_nil] at h
  | cons a l ih =>
    cases l with
    | nil =>
      rw [List.intercalate_singleton] at h
      exact Or.inr ⟨a, List.mem_cons_self .., h⟩
    | cons b r =>
      rw [List.intercalate_cons_cons] at h
      simp only [List.mem_append, List.mem_singleton] at h
      rcases h with (h | h) | h
      · exact Or.inr ⟨a, List.mem_cons_self .., h⟩
      · exact Or.inl h
      · rcases ih h with h | ⟨s, hs, m⟩
        · exact Or.inl h
        · exact Or.inr ⟨s, List.mem_cons_of_mem _ hs, m⟩

theorem series_numbers {cs : List Str} (h : ∀ c ∈ cs, Num c) (k : Nat) :
    (cs ++ List.replicate k ['x']).mapM seriesSegment =
      some (cs.map natOf ++ List.replicate k seriesTop) := by
  induction cs with
  | nil =>
    induction k with
    | zero => rfl
    | succ k ih =>
      rw [List.nil_append] at ih ⊢
      rw [List.replicate_succ, List.mapM_cons, ih]
      rfl
  | cons a l ih =>
    have ha := h a (List.mem_cons_self ..)
    have first : seriesSegment a = some (natOf a) := by
      rw [seriesSegment, not_wildcard_num ha]
      exact parse_num ha
    rw [List.cons_append, List.mapM_cons, first,
      ih fun x hx => h x (List.mem_cons_of_mem _ hx)]
    rfl

theorem branch_series_key {cs : List Str} (h : Release cs) {k : Nat} (one : 1 ≤ k)
    (four : cs.length + k ≤ 4) :
    seriesKey (List.intercalate ['.'] (cs ++ List.replicate k ['x']) ++ ['-', 'd', 'e', 'v']) =
      some ⟨cs.map natOf ++ List.replicate (4 - cs.length) seriesTop, [.dev, .close]⟩ := by
  have segment : ∀ s ∈ cs ++ List.replicate k ['x'], ∀ c ∈ s,
      c.isDigit = true ∨ c = 'x' := by
    intro s hs c hc
    rcases List.mem_append.mp hs with hs | hs
    · exact Or.inl ((num_digits (h.2 s hs)).2 c hc)
    · rw [(List.mem_replicate.mp hs).2, List.mem_singleton] at hc
      exact Or.inr hc
  have build : stripBuild (List.intercalate ['.'] (cs ++ List.replicate k ['x']) ++
      ['-', 'd', 'e', 'v']) =
      List.intercalate ['.'] (cs ++ List.replicate k ['x']) ++ ['-', 'd', 'e', 'v'] := by
    have whole : ∀ l : Str, (∀ c ∈ l, (c != '+') = true) → stripBuild l = l := by
      intro l hl
      induction l with
      | nil => rfl
      | cons c cs ih =>
        unfold stripBuild at ih ⊢
        rw [List.takeWhile_cons, hl c (List.mem_cons_self ..), ite_eq_left rfl,
          ih fun x hx => hl x (List.mem_cons_of_mem _ hx)]
    refine whole _ fun c hc => ?_
    rcases List.mem_append.mp hc with hc | hc
    · rcases mem_dotted hc with rfl | ⟨s, hs, m⟩
      · decide
      · rcases segment s hs c m with d | rfl
        · rw [bne_iff_ne]
          intro e
          rw [e] at d
          exact absurd d (by decide)
        · decide
    · exact (show ∀ x ∈ ['-', 'd', 'e', 'v'], (x != '+') = true by decide) c hc
  have dev : stripDev (List.intercalate ['.'] (cs ++ List.replicate k ['x']) ++
      ['-', 'd', 'e', 'v']) = some (List.intercalate ['.'] (cs ++ List.replicate k ['x'])) := by
    unfold stripDev
    rw [List.reverse_append, show ['-', 'd', 'e', 'v'].reverse = ['v', 'e', 'd', '-'] from rfl]
    simp [show 'd'.toLower = 'd' from by decide, show 'e'.toLower = 'e' from by decide,
      show 'v'.toLower = 'v' from by decide]
  have split : splitOnP (· == '.') (List.intercalate ['.'] (cs ++ List.replicate k ['x'])) =
      cs ++ List.replicate k ['x'] := by
    refine split_dotted (by simp [h.1]) fun s hs c hc => ?_
    rcases segment s hs c hc with d | rfl
    · exact digit_ne_dot d
    · decide
  unfold seriesKey
  rw [build, dev]
  dsimp only [Option.bind_some]
  rw [split, series_numbers h.2]
  have short : ¬4 < (cs ++ List.replicate k ['x']).length := by
    rw [List.length_append, List.length_replicate]
    omega
  have head : (cs ++ List.replicate k ['x']).head?.all Heuristic.isWildcard = false := by
    obtain ⟨a, l, e⟩ := List.exists_cons_of_ne_nil h.1
    rw [e, List.cons_append, List.head?_cons, Option.all_some]
    exact not_wildcard_num (h.2 a (e ▸ List.mem_cons_self ..))
  have wildcard : (cs ++ List.replicate k ['x']).any Heuristic.isWildcard = true :=
    List.any_eq_true.mpr ⟨['x'],
      List.mem_append_right _ (List.mem_replicate.mpr ⟨by omega, rfl⟩), by decide⟩
  rw [decide_eq_false short, head, wildcard]
  simp only [Bool.not_true, Bool.or_self, Bool.false_eq_true, ite_false, Option.map_some,
    List.append_assoc, List.length_append, List.length_replicate, List.length_map,
    List.replicate_append_replicate]
  rw [show k + (4 - (cs.length + k)) = 4 - cs.length by omega]

end ComposerAux

open ComposerAux

theorem composerUpToDate : Deps.Spec.composerUpToDate := ComposerAux.upToDate_flag

theorem composerTotalPreorder : Deps.Spec.composerTotalPreorder := by
  let classify : Str → Str ⊕ Composer.Key := fun v =>
    match Composer.branchName v with
    | some name => .inl name
    | none => .inr (Composer.versionKey v)
  have key : IsTotalPreorder Composer.rawCompare := by
    have h : Composer.rawCompare =
        fun a b => sumCmp cmpStr Composer.cmpKey (classify a) (classify b) := by
      funext a b
      dsimp only [classify, Composer.rawCompare]
      cases Composer.branchName a <;> cases Composer.branchName b <;> rfl
    rw [h]
    exact total_comap (total_sum total_str total_key) classify
  exact total_comap key Composer.stripV

theorem composerNumericBranch : Deps.Spec.composerNumericBranch := by
  intro cs k ne digits one four
  have h : Release cs := ⟨ne, digits⟩
  have padded : Release (cs ++ List.replicate (4 - cs.length)
      ['9', '9', '9', '9', '9', '9', '9']) := by
    refine ⟨by simp [ne], fun c hc => ?_⟩
    rcases List.mem_append.mp hc with hc | hc
    · exact digits c hc
    · rw [(List.mem_replicate.mp hc).2]
      unfold Num
      decide
  have numbers : (cs ++ List.replicate (4 - cs.length)
      ['9', '9', '9', '9', '9', '9', '9']).map natOf =
      cs.map natOf ++ List.replicate (4 - cs.length) Composer.seriesTop := by
    have top : natOf ['9', '9', '9', '9', '9', '9', '9'] = Composer.seriesTop := by decide
    rw [List.map_append, List.map_replicate, top]
  have digit : ∀ rest : List Str, ∀ tail : Str,
      (List.intercalate ['.'] (cs ++ rest) ++ tail).head?.any Char.isDigit = true := by
    intro rest tail
    obtain ⟨a, l, e⟩ := List.exists_cons_of_ne_nil ne
    have d := num_digits (digits a (e ▸ List.mem_cons_self ..))
    obtain ⟨x, xs, ea⟩ := List.exists_cons_of_ne_nil d.1
    have x_digit : x.isDigit = true := d.2 x (ea ▸ List.mem_cons_self ..)
    rw [e, List.cons_append]
    cases l ++ rest with
    | nil => rw [List.intercalate_singleton, ea]; simpa using x_digit
    | cons b r => rw [List.intercalate_cons_cons, ea]; simpa using x_digit
  have plain : ∀ t : Str, t.head?.any Char.isDigit = true → Composer.stripV t = t := by
    intro t ht
    cases t with
    | nil => rfl
    | cons c r =>
      have no : (c == 'v' || c == 'V') = false := by
        rw [Bool.or_eq_false_iff]
        constructor <;> refine beq_false_of_ne fun e => ?_ <;>
          have d : Char.isDigit c = true := by simpa using ht
        all_goals rw [e] at d; exact absurd d (by decide)
      simp [Composer.stripV, no]
  have left := digit (List.replicate k ['x']) ['-', 'd', 'e', 'v']
  have right := digit (List.replicate (4 - cs.length) ['9', '9', '9', '9', '9', '9', '9'])
    ['-', 'd', 'e', 'v']
  rw [Composer.compareVersions, plain _ left, plain _ right, Composer.rawCompare,
    branch_digit ((plain _ left).symm ▸ left), branch_digit ((plain _ right).symm ▸ right)]
  dsimp only
  have key := key_release_dev padded
  rw [composerRelease, numbers] at key
  rw [key, Composer.versionKey, branch_series_key h one four, Option.getD_some]
  exact total_key.refl _

theorem composerNamedBranchOrder : Deps.Spec.composerNamedBranchOrder := by
  constructor
  · intro v w hv hw
    refine compare_named ?_ (branch_digit hw)
    simp [Composer.branchName, hv]
  · intro x y
    have dev : ∀ t : Str, Composer.stripV (['d', 'e', 'v', '-'] ++ t) =
        ['d', 'e', 'v', '-'] ++ t := fun t => rfl
    have name : ∀ t : Str, Composer.branchName (['d', 'e', 'v', '-'] ++ t) = some t := fun t => rfl
    rw [Composer.compareVersions, dev, dev, Composer.rawCompare, name, name]

theorem composerDenotation : Deps.Spec.composerDenotation := by
  intro and_ v groups hand hv hne hgroups _
  have h : ∀ g ∈ groups, Group g := fun g hg =>
    group_of_clauses (hgroups g hg).1 (hgroups g hg).2
  rw [satisfies_text hand hv hne h, List.any_eq_true]
  simp only [List.all_eq_true]

theorem composerClauseDenotation : Deps.Spec.composerClauseDenotation :=
  fun v _ h _ => satisfies_word_iff v (word_of_clause h)

theorem composerMatcher : Deps.Spec.composerMatcher := by
  intro r v ⟨hr, hb⟩
  have hu : Composer.isUnresolved (trim r) = false := by
    simp only [Composer.recognised, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true] at hr
    have h := hr.1
    simp only [Composer.isUnresolved, Bool.or_eq_false_iff] at h ⊢
    obtain ⟨⟨⟨⟨h₁, h₂⟩, h₃⟩, h₄⟩, h₅⟩ := h
    rw [trim_trim]
    exact ⟨⟨⟨⟨h₁, h₂⟩, hasPlaceholder_trim h₃⟩, h₄⟩, h₅⟩
  have same : Composer.satisfies v (trim r) = Composer.satisfies v r := walk_trim ..
  obtain ⟨yes, no⟩ := compiles_iff hb hu
  unfold Composer.compiledMatches
  constructor
  · intro h
    rw [yes h]
    rfl
  · intro h
    rw [no h, same]
    rfl

theorem composerExclusion : Deps.Spec.composerExclusion := by
  intro r v _ h
  simp only [Composer.explicitlyExcluded, Bool.and_eq_true, Bool.not_eq_eq_eq_not,
    Bool.not_true] at h
  have same : Composer.satisfies v (trim r) = Composer.satisfies v r := walk_trim ..
  exact same ▸ h.1.2

theorem composerExclusionWhen : Deps.Spec.composerExclusionWhen := by
  have some_eval : ∀ (v : Str) (l : List Str), (∀ c ∈ l, Word c) →
      ((l.map (evalWord Composer.excludeLeaf (Composer.stripV v))).any id = true ↔
        ∃ c ∈ l, ComposerBans v c) := by
    intro v l hl
    rw [List.any_map, List.any_eq_true]
    constructor
    · rintro ⟨c, hc, h⟩
      exact ⟨c, hc, (eval_exclude_iff v (hl c hc)).mp h⟩
    · rintro ⟨c, hc, h⟩
      exact ⟨c, hc, (eval_exclude_iff v (hl c hc)).mpr h⟩
  constructor
  · intro and_ v group hand hv hne hcl hb hdev
    have g : Group group := group_of_clauses hne hcl
    have groups : ∀ x ∈ [group], Group x := fun x hx => by
      rw [List.mem_singleton] at hx
      exact hx ▸ g
    have framed := (framed_join hand g).1
    have text : composerText and_ [group] = join and_ group := by
      rw [composerText_eq, List.map_cons, List.map_nil, union_one]
    have hu : Composer.isUnresolved (join and_ group) = false := by
      rw [← text, composerText_eq]
      refine unresolved_text hand (by simp) (fun x hx => ?_) groups
      rw [List.mem_singleton] at hx
      exact hx ▸ hcl
    have walked : Composer.walk Composer.excludeLeaf v (join and_ group) =
        (group.map (evalWord Composer.excludeLeaf (Composer.stripV v))).any id := by
      rw [← text, composerText_eq, walk_union _ any_single hv hand (by simp) groups,
        List.any_cons, List.any_nil, Bool.or_false]
      rfl
    rw [text] at hb hdev ⊢
    have compiled : Composer.compiles (join and_ group) = true := by
      have := (compiles_iff hb (by rw [trim_framed framed]; exact hu)).2
      rw [trim_framed framed] at this
      exact this hdev
    simp only [Composer.explicitlyExcluded, trim_framed framed, compiled, Bool.true_and, walked,
      orGapBranches_no_pipe (fun hm => join_no_pipe hand g.2 _ hm rfl), Option.any_none,
      Bool.or_false, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true]
    refine (and_iff_right_of_imp fun h => ?_).trans (some_eval v group g.2)
    have banned := h
    rw [← walked] at banned
    have out := walk_exclude v (fun hm => join_no_pipe hand g.2 _ hm rfl) banned
    exact out
  · intro v branches hv hne hcl
    dsimp only
    intro hb hdev
    have words : ∀ c ∈ branches, Word c := fun c hc => word_of_clause (hcl c hc).1
    have groups : ∀ x ∈ branches.map (fun c => [c]), Group x := by
      intro x hx
      obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hx
      exact ⟨by simp, fun y hy => by rw [List.mem_singleton] at hy; exact hy ▸ words c hc⟩
    have ne : branches.map (fun c => [c]) ≠ [] := by simpa using hne
    have text : composerText ' ' (branches.map fun c => [c]) = union branches := by
      rw [composerText_eq, join_singletons]
    have framed := (framed_union hne fun c hc =>
      ⟨framed_word (words c hc), word_ne_nil (words c hc)⟩).1
    have hu : Composer.isUnresolved (union branches) = false := by
      rw [← text, composerText_eq]
      refine unresolved_text (Or.inl rfl) ne (fun x hx => ?_) groups
      obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hx
      intro y hy
      rw [List.mem_singleton] at hy
      exact hy ▸ (hcl c hc).1
    have walked : Composer.walk Composer.excludeLeaf v (union branches) =
        (branches.map (evalWord Composer.excludeLeaf (Composer.stripV v))).any id := by
      rw [← text, composerText_eq, walk_union _ any_single hv (Or.inl rfl) ne groups,
        List.any_map, List.any_map]
      congr 1
      funext c
      exact any_single _
    have admitted : Composer.satisfies v (union branches) = false ↔
        ∀ c ∈ branches, Composer.satisfies v c = false := by
      rw [← text, satisfies_text (Or.inl rfl) hv ne groups, List.any_map, List.any_eq_false]
      simp only [Function.comp, List.all_cons, List.all_nil, Bool.and_true, Bool.not_eq_true]
    rw [text] at hb hdev ⊢
    have compiled : Composer.compiles (union branches) = true := by
      have := (compiles_iff hb (by rw [trim_framed framed]; exact hu)).2
      rw [trim_framed framed] at this
      exact this hdev
    simp only [Composer.explicitlyExcluded, trim_framed framed, compiled, Bool.true_and,
      Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true, Bool.or_eq_true, walked,
      some_eval v branches words, admitted]
    refine and_congr_right fun _ => or_congr Iff.rfl ?_
    match branches, hne, hcl, words with
    | [c], _, hcl, words =>
      have w := words c (List.mem_singleton_self _)
      rw [union_one, orGapBranches_no_pipe fun hm => (word_chars w _ hm).2.2.2.1 rfl]
      refine iff_of_false (by simp) fun ⟨⟨x, hx, p⟩, ⟨y, hy, q⟩⟩ => ?_
      rw [List.mem_singleton] at hx hy
      subst hx hy
      exact not_past_short v _ p q
    | a :: b :: r, _, hcl, words =>
      rw [orGapBranches_branches words, Option.any_some, Composer.orGapExcludes]
      simp only [Bool.and_eq_true, any_filterMap_iff, Option.isNone_iff_eq_none]
      have gap := fun c hc => comparator_gap v (words c hc) (hcl c hc).2
      constructor
      · rintro ⟨⟨named, c, hc, x, hx, above⟩, d, hd, y, hy, below⟩
        exact ⟨⟨c, hc, (gap c hc).1.mp ⟨named, x, hx, above⟩⟩,
          ⟨d, hd, (gap d hd).2.mp ⟨named, y, hy, below⟩⟩⟩
      · rintro ⟨⟨c, hc, past⟩, d, hd, short⟩
        obtain ⟨named, x, hx, above⟩ := (gap c hc).1.mpr past
        obtain ⟨-, y, hy, below⟩ := (gap d hd).2.mpr short
        exact ⟨⟨named, c, hc, x, hx, above⟩, d, hd, y, hy, below⟩

theorem composerDocumentedForms : Deps.Spec.composerDocumentedForms :=
  ⟨documented_strict, documented_stable, documented_caret, documented_tilde_minor,
    documented_tilde_patch, documented_wildcard, documented_hyphen, documented_exact,
    documented_dev_bound⟩

end Deps.Proofs
