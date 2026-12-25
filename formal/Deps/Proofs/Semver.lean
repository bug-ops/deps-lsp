import Deps.Model.Semver
import Deps.Proofs.Order

/-!
# `semver::Version` precedence is a total preorder
-/

namespace Deps.Proofs

open Deps.Model Deps.Model.Semver Deps.Spec

theorem total_identifier : IsTotalPreorder cmpIdentifier := by
  have N := total_then (total_comap total_nat (List.length : Str → Nat)) total_str
  have S := total_sum N total_str
  let f : Str → Str ⊕ Str := fun s => if isNumeric s then .inl s else .inr s
  have h : cmpIdentifier = fun a b =>
      sumCmp (fun x y => (compare x.length y.length).then (cmpStr x y)) cmpStr (f a) (f b) := by
    funext a b
    simp only [cmpIdentifier, f]
    cases isNumeric a <;> cases isNumeric b <;> rfl
  rw [h]
  exact total_comap S f

theorem total_semverPre : IsTotalPreorder cmpPre :=
  total_emptyTop (total_lex total_identifier) rfl (fun _ _ => rfl) (fun _ _ => rfl)
    (fun _ _ _ _ => rfl)

theorem total_semver : IsTotalPreorder cmpVersion :=
  total_then (total_comap total_nat Version.major) <|
    total_then (total_comap total_nat Version.minor) <|
      total_then (total_comap total_nat Version.patch) (total_comap total_semverPre Version.pre)

end Deps.Proofs
