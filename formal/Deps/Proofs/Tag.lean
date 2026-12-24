import Deps.Spec.Tag
import Deps.Proofs.Order

/-!
# Proofs for `Deps.Spec.Tag`
-/

namespace Deps.Proofs

open Deps.Model

theorem total_suffix : Deps.Spec.IsTotalPreorder Tag.cmpSuffix := by
  refine ⟨fun a => ?_, fun a b => ?_, fun a b c => ?_⟩
  · cases a with
    | none => rfl
    | some x => exact total_nat.refl x
  · cases a with
    | none => cases b <;> rfl
    | some x =>
      cases b with
      | none => rfl
      | some y => exact total_nat.swap x y
  · cases a with
    | none => cases b <;> cases c <;> simp [Tag.cmpSuffix]
    | some x =>
      cases b with
      | none => cases c <;> simp [Tag.cmpSuffix]
      | some y =>
        cases c with
        | none => simp [Tag.cmpSuffix]
        | some z => exact total_nat.trans x y z

theorem total_tagIdent : Deps.Spec.IsTotalPreorder Tag.cmpIdent := by
  have N := total_then (total_comap total_nat (Prod.fst : Nat × Option Nat → Nat))
    (total_comap total_suffix Prod.snd)
  refine ⟨fun a => ?_, fun a b => ?_, fun a b c => ?_⟩
  · cases a with
    | num n s => exact N.refl (n, s)
    | alpha t => exact total_str.refl t
  · cases a with
    | num n s =>
      cases b with
      | num m t => exact N.swap (n, s) (m, t)
      | alpha t => rfl
    | alpha t =>
      cases b with
      | num m u => rfl
      | alpha u => exact total_str.swap t u
  · cases a with
    | num n s =>
      cases b with
      | num m t =>
        cases c with
        | num k u => exact N.trans (n, s) (m, t) (k, u)
        | alpha u => simp [Tag.cmpIdent]
      | alpha t =>
        cases c with
        | num k u => simp [Tag.cmpIdent]
        | alpha u => simp [Tag.cmpIdent]
    | alpha s =>
      cases b with
      | num m t => simp [Tag.cmpIdent]
      | alpha t =>
        cases c with
        | num k u => simp [Tag.cmpIdent]
        | alpha u => exact total_str.trans s t u

theorem total_tagPre : Deps.Spec.IsTotalPreorder Tag.cmpPre :=
  total_emptyTop (total_lex total_tagIdent) rfl (fun _ _ => rfl) (fun _ _ => rfl)
    (fun _ _ _ _ => rfl)

theorem tagTotalPreorder : Deps.Spec.tagTotalPreorder :=
  total_then (total_comap total_nat Tag.Version.major) <|
    total_then (total_comap total_nat Tag.Version.minor) <|
      total_then (total_comap total_nat Tag.Version.patch)
        (total_comap total_tagPre Tag.Version.pre)

end Deps.Proofs
