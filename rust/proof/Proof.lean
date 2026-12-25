module
prelude
import Init.Data.Nat.Lemmas
import Spec
public import Expected
import Anneal.InitLemmas
import Anneal.NatBitwise
import Anneal.MirWp
import Anneal.MirWp.Scalars
import Anneal.MirWp.V2Memory
import Anneal.MirWp.V2ReturnMem
import Anneal.MirWp.V2StepShield
import Anneal.MirWp.ProofErgonomics
import Anneal.MirSymExec.V2

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.InitLemmas Anneal.MirWp
open Anneal.LoopInvV2 Anneal.SccSharding Anneal.MirSymExec.V2

/-! # 1. Shared Arithmetic, BitVec, and Scalar Evaluation Helpers -/

private theorem u32_mod_eq : intWidthModulus .i32 = 4294967296 := rfl
private theorem u32_half_eq : intWidthHalfModulus .i32 = 2147483648 := rfl

private theorem nat_min_le_right (a b : Nat) : Nat.min a b ≤ b := by
  change (if a ≤ b then a else b) ≤ b
  cases h : decide (a ≤ b) with
  | true =>
    have hab : a ≤ b := of_decide_eq_true h
    rw [ite_eq_left hab]; exact hab
  | false =>
    rw [ite_eq_right (of_decide_eq_false h)]; exact Nat.le_refl b

private theorem nat_le_min {x a b : Nat} (ha : x ≤ a) (hb : x ≤ b) :
    x ≤ Nat.min a b := by
  change x ≤ (if a ≤ b then a else b)
  cases h : decide (a ≤ b) with
  | true => rw [ite_eq_left (of_decide_eq_true h)]; exact ha
  | false => rw [ite_eq_right (of_decide_eq_false h)]; exact hb

private theorem nat_min_eq_left {a b : Nat} (h : a ≤ b) : Nat.min a b = a := by
  change (if a ≤ b then a else b) = a
  rw [ite_eq_left h]

private theorem nat_min_eq_right {a b : Nat} (h : ¬ (a ≤ b)) : Nat.min a b = b := by
  change (if a ≤ b then a else b) = b
  rw [ite_eq_right h]

private theorem ofNat128_toNat {n : Nat} (hn : n < 4294967296) :
    (BitVec.ofNat 128 n).toNat = n := by
  have hMod : n < intWidthModulus .i32 := by rw [u32_mod_eq]; exact hn
  exact bv_toNat_ofNat_of_lt (Nat.lt_of_lt_of_le hMod (intWidthModulus_le_pow_128 .i32))

private theorem ofNat128_lt_u32 {n : Nat} (hn : n < 4294967296) :
    (BitVec.ofNat 128 n).toNat < intWidthModulus .i32 := by
  rw [ofNat128_toNat hn, u32_mod_eq]; exact hn

private theorem truncateBits_i32_of_lt {n : Nat} (hn : n < 4294967296) :
    truncateBits .i32 (BitVec.ofNat 128 n) = BitVec.ofNat 128 n :=
  truncateBits_of_toNat_lt (ofNat128_lt_u32 hn)

private theorem checkValV2_u32 {n : Nat} (hn : n < 4294967296) :
    checkValV2 (Spec.u32Val n) (.int .i32 false) = true :=
  checkValV2_int_iff.mpr ⟨BitVec.ofNat 128 n, rfl, truncateBits_i32_of_lt hn⟩

private theorem u32Val_of_checkVal {v : Val}
    (h : checkValV2 v (.int .i32 false) = true) :
    ∃ n : Nat, n < 4294967296 ∧ v = Spec.u32Val n := by
  let ⟨bits, hv, hTrunc⟩ := checkValV2_int_iff.mp h
  have hLt : bits.toNat < 4294967296 := by
    have hT := toNat_truncateBits .i32 bits
    rw [hTrunc, u32_mod_eq] at hT
    rw [hT]
    exact Nat.mod_lt _ (by decide)
  have hEqBits : bits = BitVec.ofNat 128 bits.toNat := by
    apply bitVec_eq_of_toNat_eq
    rw [ofNat128_toNat hLt]
  refine ⟨bits.toNat, hLt, ?_⟩
  rw [hv]
  exact congrArg (fun bv => Val.scalar ⟨.i32, false, bv⟩) hEqBits

private theorem eval_add_u32 {x y : Nat} (hx : x < 4294967296)
    (hy : y < 4294967296) (hsum : x + y < 4294967296) :
    evalBinOp .add (Spec.u32Val x) (Spec.u32Val y) = .ok (Spec.u32Val (x + y)) := by
  unfold Spec.u32Val
  rw [evalBinOp_add_unsigned_eq .i32 (ofNat128_lt_u32 hx) (ofNat128_lt_u32 hy),
      ofNat128_toNat hx, ofNat128_toNat hy, u32_mod_eq, nat_mod_eq_of_lt hsum]

private theorem eval_add_u32_mod {x y : Nat} (hx : x < 4294967296)
    (hy : y < 4294967296) :
    evalBinOp .add (Spec.u32Val x) (Spec.u32Val y) =
      .ok (Spec.u32Val (Nat.mod (x + y) 4294967296)) := by
  unfold Spec.u32Val
  rw [evalBinOp_add_unsigned_eq .i32 (ofNat128_lt_u32 hx) (ofNat128_lt_u32 hy),
      ofNat128_toNat hx, ofNat128_toNat hy, u32_mod_eq]

private theorem eval_mul_u32 {x y : Nat} (hx : x < 4294967296)
    (hy : y < 4294967296) (hprod : x * y < 4294967296) :
    evalBinOp .mul (Spec.u32Val x) (Spec.u32Val y) = .ok (Spec.u32Val (x * y)) := by
  unfold Spec.u32Val
  rw [evalBinOp_mul_unsigned_eq .i32 (ofNat128_lt_u32 hx) (ofNat128_lt_u32 hy),
      ofNat128_toNat hx, ofNat128_toNat hy, u32_mod_eq, nat_mod_eq_of_lt hprod]

private theorem eval_mul_u32_mod {x y : Nat} (hx : x < 4294967296)
    (hy : y < 4294967296) :
    evalBinOp .mul (Spec.u32Val x) (Spec.u32Val y) =
      .ok (Spec.u32Val (Nat.mod (x * y) 4294967296)) := by
  unfold Spec.u32Val
  rw [evalBinOp_mul_unsigned_eq .i32 (ofNat128_lt_u32 hx) (ofNat128_lt_u32 hy),
      ofNat128_toNat hx, ofNat128_toNat hy, u32_mod_eq]

private theorem eval_bitAnd_u32 {x y : Nat} (hx : x < 4294967296) (hy : y < 4294967296) :
    evalBinOp .bitAnd (Spec.u32Val x) (Spec.u32Val y) = .ok (Spec.u32Val (Nat.land x y)) := by
  unfold Spec.u32Val
  rw [evalBinOp_bitAnd_eq .i32 false _ _ (ofNat128_lt_u32 hx) (ofNat128_lt_u32 hy),
      ofNat128_toNat hx, ofNat128_toNat hy]
  have hLt : Nat.land x y < 4294967296 :=
    Nat.lt_of_le_of_lt (Anneal.NatBitwise.land_le_left x y) hx
  rw [truncateBits_i32_of_lt hLt]

private theorem eval_bitOr_u32 {x y : Nat} (hx : x < 4294967296) (hy : y < 4294967296) :
    evalBinOp .bitOr (Spec.u32Val x) (Spec.u32Val y) = .ok (Spec.u32Val (Nat.lor x y)) := by
  unfold Spec.u32Val
  rw [evalBinOp_bitOr_eq .i32 false _ _ (ofNat128_lt_u32 hx) (ofNat128_lt_u32 hy),
      ofNat128_toNat hx, ofNat128_toNat hy]
  have hLt : Nat.lor x y < 4294967296 :=
    Anneal.NatBitwise.lor_lt_two_pow (w := 32) hx hy
  rw [truncateBits_i32_of_lt hLt]

private theorem eval_shr_u32_signed {x k : Nat} (hx : x < 4294967296) (hk : k < 32) :
    evalBinOp .shr (Spec.u32Val x) (.scalar ⟨.i32, true, BitVec.ofNat 128 k⟩) =
      .ok (Spec.u32Val (Nat.shiftRight x k)) := by
  unfold Spec.u32Val
  have hkU32 : k < 4294967296 := Nat.lt_trans hk (by decide)
  have hkHalf : (BitVec.ofNat 128 k).toNat < intWidthHalfModulus .i32 := by
    rw [ofNat128_toNat hkU32, u32_half_eq]
    exact Nat.lt_trans hk (by decide)
  rw [evalBinOp_shr_unsigned_signed_rhs_eq .i32 .i32 (ofNat128_lt_u32 hx) hkHalf,
      ofNat128_toNat hx, ofNat128_toNat hkU32]
  have hMod : Nat.mod k (IntWidth.i32.bitWidth) = k := nat_mod_eq_of_lt hk
  rw [hMod]

private theorem decide_int_ge_ofNat (x y : Nat) :
    decide (Int.ofNat x ≥ Int.ofNat y) = decide (y ≤ x) := by
  cases h : decide (y ≤ x) with
  | true => exact decide_eq_true ((int_ofNat_le_iff y x).mpr (of_decide_eq_true h))
  | false => exact decide_eq_false (fun hi => of_decide_eq_false h ((int_ofNat_le_iff y x).mp hi))

private theorem decide_int_gt_ofNat (x y : Nat) :
    decide (Int.ofNat x > Int.ofNat y) = decide (y < x) := by
  cases h : decide (y < x) with
  | true => exact decide_eq_true ((int_ofNat_lt_iff y x).mpr (of_decide_eq_true h))
  | false => exact decide_eq_false (fun hi => of_decide_eq_false h ((int_ofNat_lt_iff y x).mp hi))

private theorem eval_ge_u32 {x y : Nat} (hx : x < 4294967296) (hy : y < 4294967296) :
    evalBinOp .ge (Spec.u32Val x) (Spec.u32Val y) = .ok (.bool (decide (y ≤ x))) := by
  unfold Spec.u32Val
  rw [(evalBinOp_cmp_eq .i32 false _ _).2.2.2.2.2,
      decodeScalar_unsigned_of_lt (ofNat128_lt_u32 hx),
      decodeScalar_unsigned_of_lt (ofNat128_lt_u32 hy),
      ofNat128_toNat hx, ofNat128_toNat hy, decide_int_ge_ofNat]

private theorem eval_gt_u32 {x y : Nat} (hx : x < 4294967296) (hy : y < 4294967296) :
    evalBinOp .gt (Spec.u32Val x) (Spec.u32Val y) = .ok (.bool (decide (y < x))) := by
  unfold Spec.u32Val
  rw [(evalBinOp_cmp_eq .i32 false _ _).2.2.2.2.1,
      decodeScalar_unsigned_of_lt (ofNat128_lt_u32 hx),
      decodeScalar_unsigned_of_lt (ofNat128_lt_u32 hy),
      ofNat128_toNat hx, ofNat128_toNat hy, decide_int_gt_ofNat]

private theorem eval_eq_u32 {x y : Nat} (hx : x < 4294967296) (hy : y < 4294967296) :
    evalBinOp .eq (Spec.u32Val x) (Spec.u32Val y) = .ok (.bool (decide (x = y))) := by
  unfold Spec.u32Val
  rw [(evalBinOp_cmp_eq .i32 false _ _).1,
      decodeScalar_unsigned_of_lt (ofNat128_lt_u32 hx),
      decodeScalar_unsigned_of_lt (ofNat128_lt_u32 hy),
      ofNat128_toNat hx, ofNat128_toNat hy]
  cases h : decide (x = y) with
  | true =>
    have hxy : x = y := of_decide_eq_true h
    subst hxy
    exact congrArg Except.ok (congrArg Val.bool (beq_self_eq_true _))
  | false =>
    have hne : x ≠ y := of_decide_eq_false h
    have hBeq : (Int.ofNat x == Int.ofNat y) = false := by
      cases hEq : (Int.ofNat x == Int.ofNat y) with
      | false => rfl
      | true =>
        have hI : Int.ofNat x = Int.ofNat y := eq_of_beq hEq
        injection hI with hN
        exact False.elim (hne hN)
    rw [hBeq]

private theorem sym_eval_binOp {args : List Val} {base : MemoryState}
    {op : BinOp} {lhs rhs : SymValV2} {vl vr vo : Val}
    (hl : lhs.evalFrom args base = some vl)
    (hr : rhs.evalFrom args base = some vr)
    (ho : evalBinOp op vl vr = .ok vo) :
    (SymValV2.binOp op lhs rhs).evalFrom args base = some vo := by
  change (match lhs.evalFrom args base with
    | none => none
    | some l =>
      match rhs.evalFrom args base with
      | none => none
      | some r => valBinOp? op l r) = some vo
  rw [hl, hr]
  dsimp only [valBinOp?]
  rw [ho]

private theorem sym_eval_intCast {args : List Val} {base : MemoryState}
    {ty : MirTy} {inner : SymValV2} {vi vo : Val}
    (hi : inner.evalFrom args base = some vi)
    (ho : evalIntToIntCast vi ty = .ok vo) :
    (SymValV2.intCast ty inner).evalFrom args base = some vo := by
  change (match inner.evalFrom args base with
    | some v => valIntCast? ty v
    | none => none) = some vo
  rw [hi]
  dsimp only [valIntCast?]
  rw [ho]

private theorem sym_checkVal_ok {args : List Val} {base : MemoryState}
    {sv : SymValV2} {ty : MirTy} {v : Val}
    (he : sv.evalFrom args base = some v) (hc : checkValV2 v ty = true) :
    symObligationHoldsV2From args base (.checkVal sv ty) :=
  ⟨v, he, hc⟩

private theorem not_diverges_of_exact {p : Program} {q : Query} {out : TerminalOut}
    {s₀ : State} (hInit : initStateV2 p q = .ok s₀)
    (hRuns : RunsV2 p (fun o => o = out) s₀) :
    WellFormedV2 p q ∧
      SatisfiesPostV2 p q (fun o => o = out) ∧
      (¬ DivergesV2 p q) ∧
      BehaviorV2 p q out := by
  let ⟨_, hExec⟩ := execProgV2_of_runsV2 hInit hRuns
  let ⟨hWf, hBeh, hNdiv, hPost⟩ := spec_and_behaviorV2_of_exec_eq hExec
  exact ⟨hWf, hPost (fun o => o = out) rfl, hNdiv, hBeh⟩

/-! # 2. Reflective Obligation & Frame Checker for 1-`u32` Pure Scalar Symbolic Terms -/

private noncomputable def isU32BitVec (bits : BitVec 128) : Bool :=
  decide (bits.toNat < 4294967296)

private noncomputable def isSmallShiftBitVec (bits : BitVec 128) : Bool :=
  decide (bits.toNat < 32)

private noncomputable def inferU32SymTy : SymValV2 → Option MirTy
  | .arg 0 => some (.int .i32 false)
  | .conc (.scalar ⟨.i32, false, bits⟩) =>
    if isU32BitVec bits then some (.int .i32 false) else none
  | .conc (.scalar ⟨.i32, true, bits⟩) =>
    if isSmallShiftBitVec bits then some (.int .i32 true) else none
  | .binOp .bitAnd l r | .binOp .bitOr l r | .binOp .add l r | .binOp .mul l r =>
    match inferU32SymTy l, inferU32SymTy r with
    | some (.int .i32 false), some (.int .i32 false) => some (.int .i32 false)
    | _, _ => none
  | .binOp .shr l r =>
    match inferU32SymTy l, inferU32SymTy r with
    | some (.int .i32 false), some (.int .i32 true) => some (.int .i32 false)
    | _, _ => none
  | .binOp .eq l r | .binOp .gt l r | .binOp .ge l r =>
    match inferU32SymTy l, inferU32SymTy r with
    | some (.int .i32 false), some (.int .i32 false) => some .bool
    | _, _ => none
  | _ => none

private theorem bool_and_split {a b : Bool} (h : (a && b) = true) :
    a = true ∧ b = true :=
  ⟨bool_and_left h, bool_and_right h⟩

private theorem mk_res_u32 {args : List Val} {base : MemoryState} {sv : SymValV2} {n : Nat}
    (hn : n < 4294967296) (he : sv.evalFrom args base = some (Spec.u32Val n)) :
    (MirTy.int .i32 false = .int .i32 false →
      ∃ m, m < 4294967296 ∧ sv.evalFrom args base = some (Spec.u32Val m)) ∧
    (MirTy.int .i32 false = .int .i32 true →
      ∃ k, k < 32 ∧ sv.evalFrom args base = some (.scalar ⟨.i32, true, BitVec.ofNat 128 k⟩)) ∧
    (MirTy.int .i32 false = .bool →
      ∃ b, sv.evalFrom args base = some (.bool b)) :=
  ⟨fun _ => ⟨n, hn, he⟩, (fun h => by cases h), (fun h => by cases h)⟩

private theorem mk_res_i32 {args : List Val} {base : MemoryState} {sv : SymValV2} {k : Nat}
    (hk : k < 32) (he : sv.evalFrom args base = some (.scalar ⟨.i32, true, BitVec.ofNat 128 k⟩)) :
    (MirTy.int .i32 true = .int .i32 false →
      ∃ m, m < 4294967296 ∧ sv.evalFrom args base = some (Spec.u32Val m)) ∧
    (MirTy.int .i32 true = .int .i32 true →
      ∃ k', k' < 32 ∧ sv.evalFrom args base = some (.scalar ⟨.i32, true, BitVec.ofNat 128 k'⟩)) ∧
    (MirTy.int .i32 true = .bool →
      ∃ b, sv.evalFrom args base = some (.bool b)) :=
  ⟨(fun h => by cases h), fun _ => ⟨k, hk, he⟩, (fun h => by cases h)⟩

private theorem mk_res_bool {args : List Val} {base : MemoryState} {sv : SymValV2} {b : Bool}
    (he : sv.evalFrom args base = some (.bool b)) :
    (MirTy.bool = .int .i32 false →
      ∃ m, m < 4294967296 ∧ sv.evalFrom args base = some (Spec.u32Val m)) ∧
    (MirTy.bool = .int .i32 true →
      ∃ k, k < 32 ∧ sv.evalFrom args base = some (.scalar ⟨.i32, true, BitVec.ofNat 128 k⟩)) ∧
    (MirTy.bool = .bool →
      ∃ b', sv.evalFrom args base = some (.bool b')) :=
  ⟨(fun h => by cases h), (fun h => by cases h), fun _ => ⟨b, he⟩⟩

private theorem match_u32_u32 {a b : Option MirTy} {r ty : MirTy}
    (h : (match a, b with
      | some (.int .i32 false), some (.int .i32 false) => some r
      | _, _ => none) = some ty) :
    a = some (.int .i32 false) ∧ b = some (.int .i32 false) ∧ r = ty := by
  cases a with
  | none => cases h
  | some ta =>
    cases ta with
    | int wa sa =>
      cases wa with
      | i32 =>
        cases sa with
        | false =>
          cases b with
          | none => cases h
          | some tb =>
            cases tb with
            | int wb sb =>
              cases wb with
              | i32 =>
                cases sb with
                | false => exact ⟨rfl, rfl, Option.some.inj h⟩
                | true => cases h
              | _ => cases h
            | _ => cases h
        | true => cases h
      | _ => cases h
    | _ => cases h

private theorem match_u32_i32 {a b : Option MirTy} {r ty : MirTy}
    (h : (match a, b with
      | some (.int .i32 false), some (.int .i32 true) => some r
      | _, _ => none) = some ty) :
    a = some (.int .i32 false) ∧ b = some (.int .i32 true) ∧ r = ty := by
  cases a with
  | none => cases h
  | some ta =>
    cases ta with
    | int wa sa =>
      cases wa with
      | i32 =>
        cases sa with
        | false =>
          cases b with
          | none => cases h
          | some tb =>
            cases tb with
            | int wb sb =>
              cases wb with
              | i32 =>
                cases sb with
                | true => exact ⟨rfl, rfl, Option.some.inj h⟩
                | false => cases h
              | _ => cases h
            | _ => cases h
        | true => cases h
      | _ => cases h
    | _ => cases h

private theorem inferU32SymTy_sound (s : Nat) (hs : s < 4294967296)
    (base : MemoryState) :
    ∀ (sv : SymValV2) (ty : MirTy),
      inferU32SymTy sv = some ty →
      (ty = .int .i32 false →
        ∃ n, n < 4294967296 ∧ sv.evalFrom [Spec.u32Val s] base = some (Spec.u32Val n)) ∧
      (ty = .int .i32 true →
        ∃ k, k < 32 ∧ sv.evalFrom [Spec.u32Val s] base = some (.scalar ⟨.i32, true, BitVec.ofNat 128 k⟩)) ∧
      (ty = .bool →
        ∃ b, sv.evalFrom [Spec.u32Val s] base = some (.bool b))
  | .arg idx, ty, hInf => by
    cases idx with
    | zero =>
      injection hInf with hTy; subst hTy
      exact mk_res_u32 hs rfl
    | succ _ => cases hInf
  | .conc v, ty, hInf => by
    cases v with
    | scalar sc =>
      cases sc with
      | mk w sg bits =>
        cases w with
        | i32 =>
          cases sg with
          | false =>
            dsimp only [inferU32SymTy] at hInf
            cases hb : isU32BitVec bits with
            | false => rw [hb] at hInf; cases hInf
            | true =>
              rw [hb] at hInf
              injection hInf with hTy; subst hTy
              let n := bits.toNat
              have hLt : n < 4294967296 := of_decide_eq_true hb
              have hEq : bits = BitVec.ofNat 128 n := by
                apply bitVec_eq_of_toNat_eq; rw [ofNat128_toNat hLt]
              have hEv : (SymValV2.conc (.scalar ⟨.i32, false, bits⟩)).evalFrom [Spec.u32Val s] base =
                  some (Spec.u32Val n) := by
                change some (Val.scalar ⟨.i32, false, bits⟩) = some (Spec.u32Val n)
                rw [hEq]; rfl
              exact mk_res_u32 hLt hEv
          | true =>
            dsimp only [inferU32SymTy] at hInf
            cases hb : isSmallShiftBitVec bits with
            | false => rw [hb] at hInf; cases hInf
            | true =>
              rw [hb] at hInf
              injection hInf with hTy; subst hTy
              let k := bits.toNat
              have hLt : k < 32 := of_decide_eq_true hb
              have hU32 : k < 4294967296 := Nat.lt_trans hLt (by decide)
              have hEq : bits = BitVec.ofNat 128 k := by
                apply bitVec_eq_of_toNat_eq; rw [ofNat128_toNat hU32]
              have hEv : (SymValV2.conc (.scalar ⟨.i32, true, bits⟩)).evalFrom [Spec.u32Val s] base =
                  some (.scalar ⟨.i32, true, BitVec.ofNat 128 k⟩) := by
                change some (Val.scalar ⟨.i32, true, bits⟩) = _
                rw [hEq]
              exact mk_res_i32 hLt hEv
        | i8 | i16 | i64 | i128 | isize => cases hInf
    | bool _ | char _ | ordering _ | unit | enumVal _ _ | ptr _ | slicePtr _ _
    | rangeTo _ | rangeFrom _ | range _ _ | optionVal _ | tuple _ | array _
    | vec _ _ _ | boxPtr _ _ | bytes _ | adtVal _ _ | dynPtr _ _ | dynMeta _ =>
      cases hInf
  | .binOp op l r, ty, hInf => by
    cases op with
    | bitAnd =>
      dsimp only [inferU32SymTy] at hInf
      let ⟨hl, hr, hTy⟩ := match_u32_u32 hInf; subst hTy
      let ⟨xl, hxl, hel⟩ := (inferU32SymTy_sound s hs base l _ hl).1 rfl
      let ⟨xr, hxr, her⟩ := (inferU32SymTy_sound s hs base r _ hr).1 rfl
      have hLt : Nat.land xl xr < 4294967296 :=
        Nat.lt_of_le_of_lt (Anneal.NatBitwise.land_le_left xl xr) hxl
      exact mk_res_u32 hLt (sym_eval_binOp hel her (eval_bitAnd_u32 hxl hxr))
    | bitOr =>
      dsimp only [inferU32SymTy] at hInf
      let ⟨hl, hr, hTy⟩ := match_u32_u32 hInf; subst hTy
      let ⟨xl, hxl, hel⟩ := (inferU32SymTy_sound s hs base l _ hl).1 rfl
      let ⟨xr, hxr, her⟩ := (inferU32SymTy_sound s hs base r _ hr).1 rfl
      have hLt : Nat.lor xl xr < 4294967296 :=
        Anneal.NatBitwise.lor_lt_two_pow (w := 32) hxl hxr
      exact mk_res_u32 hLt (sym_eval_binOp hel her (eval_bitOr_u32 hxl hxr))
    | add =>
      dsimp only [inferU32SymTy] at hInf
      let ⟨hl, hr, hTy⟩ := match_u32_u32 hInf; subst hTy
      let ⟨xl, hxl, hel⟩ := (inferU32SymTy_sound s hs base l _ hl).1 rfl
      let ⟨xr, hxr, her⟩ := (inferU32SymTy_sound s hs base r _ hr).1 rfl
      exact mk_res_u32 (Nat.mod_lt _ (by decide)) (sym_eval_binOp hel her (eval_add_u32_mod hxl hxr))
    | mul =>
      dsimp only [inferU32SymTy] at hInf
      let ⟨hl, hr, hTy⟩ := match_u32_u32 hInf; subst hTy
      let ⟨xl, hxl, hel⟩ := (inferU32SymTy_sound s hs base l _ hl).1 rfl
      let ⟨xr, hxr, her⟩ := (inferU32SymTy_sound s hs base r _ hr).1 rfl
      exact mk_res_u32 (Nat.mod_lt _ (by decide)) (sym_eval_binOp hel her (eval_mul_u32_mod hxl hxr))
    | shr =>
      dsimp only [inferU32SymTy] at hInf
      let ⟨hl, hr, hTy⟩ := match_u32_i32 hInf; subst hTy
      let ⟨xl, hxl, hel⟩ := (inferU32SymTy_sound s hs base l _ hl).1 rfl
      let ⟨kr, hkr, her⟩ := (inferU32SymTy_sound s hs base r _ hr).2.1 rfl
      have hLt : Nat.shiftRight xl kr < 4294967296 :=
        Nat.lt_of_le_of_lt (Nat.shiftRight_le xl kr) hxl
      exact mk_res_u32 hLt (sym_eval_binOp hel her (eval_shr_u32_signed hxl hkr))
    | eq =>
      dsimp only [inferU32SymTy] at hInf
      let ⟨hl, hr, hTy⟩ := match_u32_u32 hInf; subst hTy
      let ⟨xl, hxl, hel⟩ := (inferU32SymTy_sound s hs base l _ hl).1 rfl
      let ⟨xr, hxr, her⟩ := (inferU32SymTy_sound s hs base r _ hr).1 rfl
      exact mk_res_bool (sym_eval_binOp hel her (eval_eq_u32 hxl hxr))
    | gt =>
      dsimp only [inferU32SymTy] at hInf
      let ⟨hl, hr, hTy⟩ := match_u32_u32 hInf; subst hTy
      let ⟨xl, hxl, hel⟩ := (inferU32SymTy_sound s hs base l _ hl).1 rfl
      let ⟨xr, hxr, her⟩ := (inferU32SymTy_sound s hs base r _ hr).1 rfl
      exact mk_res_bool (sym_eval_binOp hel her (eval_gt_u32 hxl hxr))
    | ge =>
      dsimp only [inferU32SymTy] at hInf
      let ⟨hl, hr, hTy⟩ := match_u32_u32 hInf; subst hTy
      let ⟨xl, hxl, hel⟩ := (inferU32SymTy_sound s hs base l _ hl).1 rfl
      let ⟨xr, hxr, her⟩ := (inferU32SymTy_sound s hs base r _ hr).1 rfl
      exact mk_res_bool (sym_eval_binOp hel her (eval_ge_u32 hxl hxr))
    | _ => cases hInf
  | .boolNot _, _, hInf => by cases hInf
  | .unOp _ _, _, hInf => by cases hInf
  | .intCast _ _, _, hInf => by cases hInf
  | .projField _ _, _, hInf => by cases hInf
  | .projIndex _ _ _, _, hInf => by cases hInf
  | .intToBytes _ _ _ _, _, hInf => by cases hInf
  | .intFromBytes _ _ _ _, _, hInf => by cases hInf
  | .tuple _, _, hInf => by cases hInf
  | .structVal _ _, _, hInf => by cases hInf
  | .array _, _, hInf => by cases hInf
  | .ptrAdd _ _ _ _, _, hInf => by cases hInf
  | .load _ _ _, _, hInf => by cases hInf
  | .ptrToPtr _ _ _, _, hInf => by cases hInf
  | .sliceLen _, _, hInf => by cases hInf
  | .sliceConstElemPtr _ _ _ _ _ _, _, hInf => by cases hInf
  | .sliceDynElemPtr _ _ _ _, _, hInf => by cases hInf
  | .discriminant _ _ _, _, hInf => by cases hInf

private noncomputable def checkU32Ob : SymObligationV2 → Bool
  | .checkVal sv (.int .i32 false) =>
    match inferU32SymTy sv with
    | some (.int .i32 false) => true
    | _ => false
  | .checkVal sv .bool =>
    match inferU32SymTy sv with
    | some .bool => true
    | _ => false
  | _ => false

private noncomputable def checkU32Obs : List SymObligationV2 → Bool
  | [] => true
  | o :: rest => checkU32Ob o && checkU32Obs rest

private theorem checkU32Ob_sound {s : Nat} (hs : s < 4294967296) (base : MemoryState)
    {o : SymObligationV2} (h : checkU32Ob o = true) :
    symObligationHoldsV2From [Spec.u32Val s] base o := by
  cases o with
  | checkVal sv ty =>
    cases ty with
    | int w sg =>
      cases w with
      | i32 =>
        cases sg with
        | false =>
          dsimp only [checkU32Ob] at h
          cases hi : inferU32SymTy sv with
          | none => rw [hi] at h; cases h
          | some it =>
            rw [hi] at h
            cases it with
            | int wi si =>
              cases wi with
              | i32 =>
                cases si with
                | false =>
                  let ⟨n, hn, he⟩ := (inferU32SymTy_sound s hs base sv _ hi).1 rfl
                  exact ⟨Spec.u32Val n, he, checkValV2_u32 hn⟩
                | true => cases h
              | _ => cases h
            | _ => cases h
        | true => cases h
      | _ => cases h
    | bool =>
      dsimp only [checkU32Ob] at h
      cases hi : inferU32SymTy sv with
      | none => rw [hi] at h; cases h
      | some it =>
        rw [hi] at h
        cases it with
        | bool =>
          let ⟨b, he⟩ := (inferU32SymTy_sound s hs base sv _ hi).2.2 rfl
          exact ⟨.bool b, he, rfl⟩
        | _ => cases h
    | _ => cases h
  | _ => cases h

private theorem checkU32Obs_sound {s : Nat} (hs : s < 4294967296) (base : MemoryState) :
    ∀ {obs : List SymObligationV2}, checkU32Obs obs = true →
      symObligationsHoldV2From [Spec.u32Val s] base obs
  | [], _ => True.intro
  | o :: rest, h => by
    dsimp only [checkU32Obs] at h
    have h1 : checkU32Ob o = true := bool_and_left h
    have h2 : checkU32Obs rest = true := bool_and_right h
    exact ⟨checkU32Ob_sound hs base h1, checkU32Obs_sound hs base h2⟩

private noncomputable def checkU32SymSlot : SymSlotV2 → Bool
  | .dead => true
  | .uninit _ => true
  | .val sv =>
    match inferU32SymTy sv with
    | some (.int .i32 false) => true
    | some .bool => true
    | _ => false
  | .partialTuple _ => false

private noncomputable def checkU32SlotList : List SymSlotV2 → Bool
  | [] => true
  | sl :: rest => checkU32SymSlot sl && checkU32SlotList rest

private theorem checkU32SymSlot_concretize {s : Nat} (hs : s < 4294967296)
    (base : MemoryState) {sl : SymSlotV2} (h : checkU32SymSlot sl = true) :
    ∃ ls : LocalSlot, SymSlotV2.concretizeFrom [Spec.u32Val s] base sl = some ls := by
  cases sl with
  | dead => exact ⟨.dead, rfl⟩
  | uninit ty => exact ⟨liveUninitSlot ty, rfl⟩
  | partialTuple _ => cases h
  | val sv =>
    dsimp only [checkU32SymSlot] at h
    cases hi : inferU32SymTy sv with
    | none => rw [hi] at h; cases h
    | some it =>
      rw [hi] at h
      cases it with
      | int wi si =>
        cases wi with
        | i32 =>
          cases si with
          | false =>
            let ⟨n, _, he⟩ := (inferU32SymTy_sound s hs base sv _ hi).1 rfl
            refine ⟨.immediate (some (Spec.u32Val n)), ?_⟩
            unfold SymSlotV2.concretizeFrom; dsimp only; rw [he]
          | true => cases h
        | _ => cases h
      | bool =>
        let ⟨b, he⟩ := (inferU32SymTy_sound s hs base sv _ hi).2.2 rfl
        refine ⟨.immediate (some (.bool b)), ?_⟩
        unfold SymSlotV2.concretizeFrom; dsimp only; rw [he]
      | _ => cases h

private theorem checkU32SlotList_concretize {s : Nat} (hs : s < 4294967296)
    (base : MemoryState) :
    ∀ {sls : List SymSlotV2}, checkU32SlotList sls = true →
      ∃ lss : List LocalSlot,
        listMapOpt (SymSlotV2.concretizeFrom [Spec.u32Val s] base) sls = some lss
  | [], _ => ⟨[], rfl⟩
  | sl :: rest, h => by
    dsimp only [checkU32SlotList] at h
    let ⟨l0, hl0⟩ := checkU32SymSlot_concretize hs base (bool_and_left h)
    let ⟨lr, hlr⟩ := checkU32SlotList_concretize hs base (bool_and_right h)
    refine ⟨l0 :: lr, ?_⟩
    dsimp only [listMapOpt, List.foldr]
    rw [hl0]
    dsimp only [listMapOpt] at hlr
    rw [hlr]

/-! # 3. Security Policy Invariants (`Spec.policyInvariants`) -/

private theorem nat_testBit_mod_256 (s k : Nat) (hk : k < 8) :
    (Nat.mod s 256).testBit k = s.testBit k := by
  have h256 : (256 : Nat) = Nat.pow 2 8 := rfl
  rw [h256, Anneal.NatBitwise.testBit_mod_two_pow, decide_eq_true hk]
  rfl

private theorem nat_land_shr_one_eq_testBit (m k : Nat) :
    Nat.land (Nat.shiftRight m k) 1 = if m.testBit k then 1 else 0 := by
  have hMod : Nat.land (Nat.shiftRight m k) 1 = Nat.mod (Nat.shiftRight m k) 2 :=
    Anneal.NatBitwise.land_two_pow_sub_one_eq_mod (Nat.shiftRight m k) 1
  have hShr : Nat.shiftRight m k = Nat.div m (Nat.pow 2 k) := Nat.shiftRight_eq_div_pow m k
  rw [hMod, hShr, Anneal.NatBitwise.testBit_eq]
  have hLt2 : Nat.mod (Nat.div m (Nat.pow 2 k)) 2 < 2 := Nat.mod_lt _ (by decide)
  cases hV : Nat.mod (Nat.div m (Nat.pow 2 k)) 2 with
  | zero => rfl
  | succ r =>
    cases r with
    | zero => rfl
    | succ r' =>
      rw [hV] at hLt2
      exact False.elim (Nat.not_lt_zero r' (Nat.lt_of_succ_lt_succ (Nat.lt_of_succ_lt_succ hLt2)))

private theorem nat_land_255_testBit {s k : Nat} (hk : k < 8) :
    (Nat.land s 255).testBit k = s.testBit k := by
  have h255 : Nat.land s 255 = Nat.mod s 256 :=
    Anneal.NatBitwise.land_two_pow_sub_one_eq_mod s 8
  rw [h255]
  exact nat_testBit_mod_256 s k hk

private theorem policy_invariants_holds : Spec.policyInvariants := by
  refine ⟨?p1, ?p2, ?p3, ?p4, ?p5, ?p6, ?p7, ?p8, ?p9, ?p10, ?p11, ?p12, ?p13⟩
  · intro k pr n; cases k <;> cases pr <;> cases n <;> decide
  · intro k pr n; cases k <;> cases pr <;> cases n <;> decide
  · intro b hb
    match b with
    | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 => decide
    | b' + 8 => exact False.elim (Nat.not_lt_zero b' (Nat.lt_of_add_lt_add_right hb))
  · intro s h0 h1 h2 h3
    unfold Spec.signalScoreModel Spec.signalRawWeight Spec.severityModel
    rw [h0, h1, h2, h3]
    cases s.testBit 4 <;> cases s.testBit 5 <;> cases s.testBit 6 <;> cases s.testBit 7 <;> decide
  · intro s hStrong hOp
    have hGe40 : 40 ≤
        (if s.testBit 0 then 40 else 0) + (if s.testBit 1 then 40 else 0) +
        (if s.testBit 2 then 40 else 0) + (if s.testBit 3 then 40 else 0) := by
      cases hStrong with
      | inl h0 => rw [h0]; exact Nat.le_trans (Nat.le_add_right 40 _) (Nat.le_trans (Nat.le_add_right _ _) (Nat.le_add_right _ _))
      | inr hStrong =>
        cases hStrong with
        | inl h1 => rw [h1]; exact Nat.le_trans (Nat.le_add_left 40 _) (Nat.le_trans (Nat.le_add_right _ _) (Nat.le_add_right _ _))
        | inr hStrong =>
          cases hStrong with
          | inl h2 => rw [h2]; exact Nat.le_trans (Nat.le_add_left 40 _) (Nat.le_add_right _ _)
          | inr h3 => rw [h3]; exact Nat.le_add_left 40 _
    have hGe10 : 10 ≤
        (if s.testBit 4 then 10 else 0) + (if s.testBit 5 then 15 else 0) +
        (if s.testBit 6 then 15 else 0) + (if s.testBit 7 then 5 else 0) := by
      cases hOp with
      | inl h4 => rw [h4]; exact Nat.le_trans (Nat.le_add_right 10 _) (Nat.le_trans (Nat.le_add_right _ _) (Nat.le_add_right _ _))
      | inr hOp =>
        cases hOp with
        | inl h5 => rw [h5]; exact Nat.le_trans (by decide : 10 ≤ 15) (Nat.le_trans (Nat.le_add_left 15 _) (Nat.le_trans (Nat.le_add_right _ _) (Nat.le_add_right _ _)))
        | inr h6 => rw [h6]; exact Nat.le_trans (by decide : 10 ≤ 15) (Nat.le_trans (Nat.le_add_left 15 _) (Nat.le_add_right _ _))
    have hRaw : 50 ≤ Spec.signalRawWeight s := by
      unfold Spec.signalRawWeight
      have hAssoc :
          (if s.testBit 0 then 40 else 0) + (if s.testBit 1 then 40 else 0) +
          (if s.testBit 2 then 40 else 0) + (if s.testBit 3 then 40 else 0) +
          ((if s.testBit 4 then 10 else 0) + (if s.testBit 5 then 15 else 0) +
           (if s.testBit 6 then 15 else 0) + (if s.testBit 7 then 5 else 0)) =
          (if s.testBit 0 then 40 else 0) + (if s.testBit 1 then 40 else 0) +
          (if s.testBit 2 then 40 else 0) + (if s.testBit 3 then 40 else 0) +
          (if s.testBit 4 then 10 else 0) + (if s.testBit 5 then 15 else 0) +
          (if s.testBit 6 then 15 else 0) + (if s.testBit 7 then 5 else 0) := by
        simp [Nat.add_assoc]
      rw [← hAssoc]
      exact Nat.add_le_add hGe40 hGe10
    have hScore : 50 ≤ Spec.signalScoreModel s := nat_le_min hRaw (by decide)
    refine ⟨hScore, ?_⟩
    unfold Spec.severityModel
    rw [ite_eq_left hScore]
  · refine ⟨fun s => nat_min_le_right _ 100, by decide⟩
  · intro s
    unfold Spec.signalScoreModel Spec.signalRawWeight
    rw [nat_testBit_mod_256 s 0 (by decide),
        nat_testBit_mod_256 s 1 (by decide),
        nat_testBit_mod_256 s 2 (by decide),
        nat_testBit_mod_256 s 3 (by decide),
        nat_testBit_mod_256 s 4 (by decide),
        nat_testBit_mod_256 s 5 (by decide),
        nat_testBit_mod_256 s 6 (by decide),
        nat_testBit_mod_256 s 7 (by decide)]
  · refine ⟨?_, ?_⟩
    · intro a b hab
      unfold Spec.severityModel
      cases h50a : decide (50 ≤ a) with
      | true =>
        have h1 : 50 ≤ a := of_decide_eq_true h50a
        have h2 : 50 ≤ b := Nat.le_trans h1 hab
        rw [ite_eq_left h1, ite_eq_left h2]; exact Nat.le_refl 2
      | false =>
        have h1 : ¬ (50 ≤ a) := of_decide_eq_false h50a
        rw [ite_eq_right h1]
        cases h25a : decide (25 ≤ a) with
        | true =>
          have h2 : 25 ≤ a := of_decide_eq_true h25a
          have h2b : 25 ≤ b := Nat.le_trans h2 hab
          rw [ite_eq_left h2]
          cases h50b : decide (50 ≤ b) with
          | true => rw [ite_eq_left (of_decide_eq_true h50b)]; decide
          | false => rw [ite_eq_right (of_decide_eq_false h50b), ite_eq_left h2b]; exact Nat.le_refl 1
        | false =>
          rw [ite_eq_right (of_decide_eq_false h25a)]
          exact Nat.zero_le _
    · intro x
      unfold Spec.severityModel
      cases h50 : decide (50 ≤ x) with
      | true => rw [ite_eq_left (of_decide_eq_true h50)]; exact Nat.le_refl 2
      | false =>
        rw [ite_eq_right (of_decide_eq_false h50)]
        cases h25 : decide (25 ≤ x) with
        | true => rw [ite_eq_left (of_decide_eq_true h25)]; decide
        | false => rw [ite_eq_right (of_decide_eq_false h25)]; decide
  · intro a b cap
    unfold Spec.satAddCapModel
    exact ⟨by rw [Nat.add_comm], nat_min_le_right _ _⟩
  · intro h d inc hInc
    unfold Spec.auditExitModel
    cases hh : decide (0 < h) with
    | true => rw [ite_eq_left (of_decide_eq_true hh)]; decide
    | false => rw [ite_eq_right (of_decide_eq_false hh), ite_eq_left hInc]; decide
  · intro h d inc hPos
    unfold Spec.auditExitModel
    rw [ite_eq_left hPos]
  · refine ⟨?_, ?_⟩
    · intro h d inc
      unfold Spec.auditExitModel
      cases hh : decide (0 < h) with
      | true => rw [ite_eq_left (of_decide_eq_true hh)]; decide
      | false =>
        rw [ite_eq_right (of_decide_eq_false hh)]
        cases hi : decide (0 < inc) with
        | true => rw [ite_eq_left (of_decide_eq_true hi)]; decide
        | false =>
          rw [ite_eq_right (of_decide_eq_false hi)]
          cases hd : decide (0 < d) with
          | true => rw [ite_eq_left (of_decide_eq_true hd)]; decide
          | false => rw [ite_eq_right (of_decide_eq_false hd)]; decide
    · intro h d inc
      unfold Spec.auditExitModel
      constructor
      · intro hEq
        cases hh : decide (0 < h) with
        | true => rw [ite_eq_left (of_decide_eq_true hh)] at hEq; cases hEq
        | false =>
          have hnh : ¬ (0 < h) := of_decide_eq_false hh
          rw [ite_eq_right hnh] at hEq
          cases hi : decide (0 < inc) with
          | true => rw [ite_eq_left (of_decide_eq_true hi)] at hEq; cases hEq
          | false =>
            have hni : ¬ (0 < inc) := of_decide_eq_false hi
            rw [ite_eq_right hni] at hEq
            cases hd : decide (0 < d) with
            | true => rw [ite_eq_left (of_decide_eq_true hd)] at hEq; cases hEq
            | false =>
              have hnd : ¬ (0 < d) := of_decide_eq_false hd
              exact ⟨Nat.eq_zero_of_not_pos hnh, Nat.eq_zero_of_not_pos hnd, Nat.eq_zero_of_not_pos hni⟩
      · intro ⟨hh, hd, hi⟩
        subst hh; subst hd; subst hi; rfl
  · refine ⟨?_, by decide, by decide⟩
    intro l pr t
    unfold Spec.correlateModel
    exact Nat.lt_of_le_of_lt (Anneal.NatBitwise.land_le_right _ 255) (by decide)

/-! # 4. Body 0 (`risk_score`) — Reflective `symExecTreeV2` Proof -/

private noncomputable def svU32 (n : Nat) : SymValV2 := .conc (Spec.u32Val n)
private noncomputable def svI32 (n : Nat) : SymValV2 := .conc (.scalar ⟨.i32, true, BitVec.ofNat 128 n⟩)
private noncomputable def tyU32 : MirTy := .int .i32 false

private noncomputable def b0_c0 : SymValV2 := .intCast tyU32 (.arg 0)
private noncomputable def b0_t0 : SymValV2 := .binOp .mul b0_c0 (svU32 50)
private noncomputable def b0_c1 : SymValV2 := .intCast tyU32 (.arg 1)
private noncomputable def b0_t1 : SymValV2 := .binOp .mul b0_c1 (svU32 5)
private noncomputable def b0_s1 : SymValV2 := .binOp .add b0_t0 b0_t1
private noncomputable def b0_c2 : SymValV2 := .intCast tyU32 (.arg 2)
private noncomputable def b0_t2 : SymValV2 := .binOp .mul b0_c2 (svU32 25)
private noncomputable def b0_s2 : SymValV2 := .binOp .add b0_s1 b0_t2
private noncomputable def b0_c3 : SymValV2 := .intCast tyU32 (.arg 3)
private noncomputable def b0_t3 : SymValV2 := .binOp .mul b0_c3 (svU32 15)
private noncomputable def b0_s3 : SymValV2 := .binOp .add b0_s2 b0_t3

private noncomputable def tree0 : SymTreeV2 :=
  .ret tyU32 b0_s3 [
    .checkVal (.arg 0) .bool, .checkVal b0_c0 tyU32, .checkVal b0_t0 tyU32,
    .checkVal (.arg 1) .bool, .checkVal b0_c1 tyU32, .checkVal b0_t1 tyU32,
    .checkVal b0_s1 tyU32,
    .checkVal (.arg 2) .bool, .checkVal b0_c2 tyU32, .checkVal b0_t2 tyU32,
    .checkVal b0_s2 tyU32,
    .checkVal (.arg 3) .bool, .checkVal b0_c3 tyU32, .checkVal b0_t3 tyU32,
    .checkVal b0_s3 tyU32
  ]

private theorem exec_tree0 :
    symExecTreeV2 Captured.body_0 SymCutConfigV2.empty 60
      (initSymFrameV2 0 Captured.body_0) [] = .ok tree0 := rfl

private theorem body0_exact (u k pr n : Bool) (cm : CallerMemory)
    (hCM : validCallerMemory cm = true) :
    WellFormedV2 (entryProgForBody Captured.program 0)
      { args := [.bool u, .bool k, .bool pr, .bool n], callerMem := cm } ∧
    Spec.exactReturnV2 Captured.program 0 [.bool u, .bool k, .bool pr, .bool n] cm
      (Spec.riskScoreModel u k pr n) := by
  let args : List Val := [.bool u, .bool k, .bool pr, .bool n]
  let q : Query := { args := args, callerMem := cm }
  let base := entryMemoryWithCaller cm
  have hValid : ValidEntryArgsV2 Captured.body_0 q := ⟨hCM, rfl, rfl, rfl, rfl⟩
  have hArgLen : ∀ i, i < Captured.body_0.argumentCount →
      ∃ v, Trusted.MirSemantics.getElem? q.args i = some v := by
    intro i hi
    match i with
    | 0 => exact ⟨.bool u, rfl⟩
    | 1 => exact ⟨.bool k, rfl⟩
    | 2 => exact ⟨.bool pr, rfl⟩
    | 3 => exact ⟨.bool n, rfl⟩
    | i' + 4 => exact False.elim (Nat.not_lt_zero i' (Nat.lt_of_add_lt_add_right hi))
  have hu : Spec.boolNat u < 2 := by cases u <;> decide
  have hk : Spec.boolNat k < 2 := by cases k <;> decide
  have hp : Spec.boolNat pr < 2 := by cases pr <;> decide
  have hn : Spec.boolNat n < 2 := by cases n <;> decide
  have hc0 : b0_c0.evalFrom args base = some (Spec.u32Val (Spec.boolNat u)) :=
    sym_eval_intCast rfl (evalIntToIntCast_bool u .i32 false)
  have ht0 : b0_t0.evalFrom args base = some (Spec.u32Val (Spec.boolNat u * 50)) :=
    sym_eval_binOp hc0 rfl (eval_mul_u32 (Nat.lt_trans hu (by decide)) (by decide) (by cases u <;> decide))
  have hc1 : b0_c1.evalFrom args base = some (Spec.u32Val (Spec.boolNat k)) :=
    sym_eval_intCast rfl (evalIntToIntCast_bool k .i32 false)
  have ht1 : b0_t1.evalFrom args base = some (Spec.u32Val (Spec.boolNat k * 5)) :=
    sym_eval_binOp hc1 rfl (eval_mul_u32 (Nat.lt_trans hk (by decide)) (by decide) (by cases k <;> decide))
  have hs1 : b0_s1.evalFrom args base = some (Spec.u32Val (Spec.boolNat u * 50 + Spec.boolNat k * 5)) :=
    sym_eval_binOp ht0 ht1 (eval_add_u32 (by cases u <;> decide) (by cases k <;> decide) (by cases u <;> cases k <;> decide))
  have hc2 : b0_c2.evalFrom args base = some (Spec.u32Val (Spec.boolNat pr)) :=
    sym_eval_intCast rfl (evalIntToIntCast_bool pr .i32 false)
  have ht2 : b0_t2.evalFrom args base = some (Spec.u32Val (Spec.boolNat pr * 25)) :=
    sym_eval_binOp hc2 rfl (eval_mul_u32 (Nat.lt_trans hp (by decide)) (by decide) (by cases pr <;> decide))
  have hs2 : b0_s2.evalFrom args base = some (Spec.u32Val (Spec.boolNat u * 50 + Spec.boolNat k * 5 + Spec.boolNat pr * 25)) :=
    sym_eval_binOp hs1 ht2 (eval_add_u32 (by cases u <;> cases k <;> decide) (by cases pr <;> decide) (by cases u <;> cases k <;> cases pr <;> decide))
  have hc3 : b0_c3.evalFrom args base = some (Spec.u32Val (Spec.boolNat n)) :=
    sym_eval_intCast rfl (evalIntToIntCast_bool n .i32 false)
  have ht3 : b0_t3.evalFrom args base = some (Spec.u32Val (Spec.boolNat n * 15)) :=
    sym_eval_binOp hc3 rfl (eval_mul_u32 (Nat.lt_trans hn (by decide)) (by decide) (by cases n <;> decide))
  have hResEq : Spec.boolNat u * 50 + Spec.boolNat k * 5 + Spec.boolNat pr * 25 + Spec.boolNat n * 15 =
      Spec.riskScoreModel u k pr n := by
    cases u <;> cases k <;> cases pr <;> cases n <;> rfl
  have hResLt : Spec.riskScoreModel u k pr n < 4294967296 := by
    cases u <;> cases k <;> cases pr <;> cases n <;> decide
  have hs3 : b0_s3.evalFrom args base = some (Spec.u32Val (Spec.riskScoreModel u k pr n)) := by
    rw [← hResEq]
    exact sym_eval_binOp hs2 ht3
      (eval_add_u32 (by cases u <;> cases k <;> cases pr <;> decide) (by cases n <;> decide)
        (by rw [hResEq]; exact hResLt))
  have hHolds : SymTreeHoldsV2 (entryProgForBody Captured.program 0) q
      (fun o => o = Spec.retU32 (Spec.riskScoreModel u k pr n) cm)
      (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) tree0 := by
    refine ⟨?obs, base, Spec.u32Val (Spec.riskScoreModel u k pr n), rfl, hs3, rfl, rfl, ?post⟩
    · exact ⟨sym_checkVal_ok rfl rfl,
        sym_checkVal_ok hc0 (checkValV2_u32 (Nat.lt_trans hu (by decide))),
        sym_checkVal_ok ht0 (checkValV2_u32 (by cases u <;> decide)),
        sym_checkVal_ok rfl rfl,
        sym_checkVal_ok hc1 (checkValV2_u32 (Nat.lt_trans hk (by decide))),
        sym_checkVal_ok ht1 (checkValV2_u32 (by cases k <;> decide)),
        sym_checkVal_ok hs1 (checkValV2_u32 (by cases u <;> cases k <;> decide)),
        sym_checkVal_ok rfl rfl,
        sym_checkVal_ok hc2 (checkValV2_u32 (Nat.lt_trans hp (by decide))),
        sym_checkVal_ok ht2 (checkValV2_u32 (by cases pr <;> decide)),
        sym_checkVal_ok hs2 (checkValV2_u32 (by cases u <;> cases k <;> cases pr <;> decide)),
        sym_checkVal_ok rfl rfl,
        sym_checkVal_ok hc3 (checkValV2_u32 (Nat.lt_trans hn (by decide))),
        sym_checkVal_ok ht3 (checkValV2_u32 (by cases n <;> decide)),
        sym_checkVal_ok hs3 (checkValV2_u32 hResLt),
        True.intro⟩
    · rw [extractCallerMemory_entry cm hCM]; rfl
  let ctx : BodyCtx := ⟨Captured.program, 0, Captured.body_0⟩
  have hInit := ctx.initStateV2_ok_frameV2 rfl rfl hValid rfl
  have hRuns := symExecTreeV2_sound hCM (fun _ _ _ h => False.elim h)
    (fun _ _ _ _ _ _ h => False.elim h) (p := entryProgForBody Captured.program 0)
    (body := Captured.body_0) rfl rfl (initSymFrameV2_locals_wf 0 Captured.body_0)
    (initSymFrameV2_concretize hArgLen) exec_tree0 hHolds
  let ⟨hWf, hPost, hNdiv, hBeh⟩ := not_diverges_of_exact hInit hRuns
  exact ⟨hWf, hPost, hNdiv, hBeh⟩

/-! # 5. Body 1 (`signal_risk_score`) — Modular Cutpoint `symExecTreeV2` Proof -/

private theorem svU32_eval (args : List Val) (base : MemoryState) (n : Nat) :
    (svU32 n).evalFrom args base = some (Spec.u32Val n) := rfl

private theorem svI32_eval (args : List Val) (base : MemoryState) (k : Nat) :
    (svI32 k).evalFrom args base = some (.scalar ⟨.i32, true, BitVec.ofNat 128 k⟩) := rfl

private def intWidthEq : IntWidth → IntWidth → Bool
  | .i8, .i8 => true | .i16, .i16 => true | .i32, .i32 => true
  | .i64, .i64 => true | .i128, .i128 => true | .isize, .isize => true
  | _, _ => false

private theorem intWidthEq_eq {a b : IntWidth} (h : intWidthEq a b = true) : a = b := by
  cases a <;> cases b <;> first | rfl | cases h

private def binOpEq : BinOp → BinOp → Bool
  | .add, .add => true | .mul, .mul => true | .bitAnd, .bitAnd => true
  | .bitOr, .bitOr => true | .shr, .shr => true | .eq, .eq => true
  | .gt, .gt => true | .ge, .ge => true
  | _, _ => false

private theorem binOpEq_eq {a b : BinOp} (h : binOpEq a b = true) : a = b := by
  cases a <;> cases b <;> first | rfl | cases h

private def symMemIsEntry : SymMemV2 → Bool
  | .entry => true
  | _ => false

private theorem symMemIsEntry_eq {m : SymMemV2} (h : symMemIsEntry m = true) : m = .entry := by
  cases m with
  | entry => rfl
  | store _ _ _ _ => cases h

private noncomputable def symValEq : SymValV2 → SymValV2 → Bool
  | .arg i, .arg j => i == j
  | .conc (.scalar ⟨w1, s1, b1⟩), .conc (.scalar ⟨w2, s2, b2⟩) =>
    intWidthEq w1 w2 && (s1 == s2) && (b1.toNat == b2.toNat)
  | .binOp o1 l1 r1, .binOp o2 l2 r2 =>
    binOpEq o1 o2 && symValEq l1 l2 && symValEq r1 r2
  | _, _ => false

private theorem symValEq_eq : ∀ (a b : SymValV2), symValEq a b = true → a = b := by
  intro a
  cases a with
  | arg i =>
    intro b h
    cases b with
    | arg j => exact congrArg SymValV2.arg (eq_of_beq h)
    | _ => dsimp only [symValEq] at h; cases h
  | conc v1 =>
    intro b h
    cases v1 with
    | scalar sc1 =>
      cases sc1 with | mk w1 s1 b1 =>
      cases b with
      | conc v2 =>
        cases v2 with
        | scalar sc2 =>
          cases sc2 with | mk w2 s2 b2 =>
          dsimp only [symValEq] at h
          have hw := intWidthEq_eq (bool_and_left (bool_and_left h))
          have hs := eq_of_beq (bool_and_right (bool_and_left h))
          have hb := bitVec_eq_of_toNat_eq (eq_of_beq (bool_and_right h))
          subst hw; subst hs; subst hb; rfl
        | _ => cases h
      | _ => cases h
    | _ => cases h
  | binOp o1 l1 r1 =>
    intro b h
    cases b with
    | binOp o2 l2 r2 =>
      dsimp only [symValEq] at h
      have ho := binOpEq_eq (bool_and_left (bool_and_left h))
      have hl := symValEq_eq l1 l2 (bool_and_right (bool_and_left h))
      have hr := symValEq_eq r1 r2 (bool_and_right h)
      subst ho; subst hl; subst hr; rfl
    | _ => dsimp only [symValEq] at h; cases h
  | _ =>
    intro b h; dsimp only [symValEq] at h; cases h

private noncomputable def b1_m : SymValV2 := .binOp .bitAnd (.arg 0) (svU32 255)
private noncomputable def b1_bit (k : Nat) : SymValV2 :=
  if k == 0 then .binOp .bitAnd b1_m (svU32 1)
  else .binOp .bitAnd (.binOp .shr b1_m (svI32 k)) (svU32 1)
private noncomputable def b1_op : SymValV2 :=
  .binOp .add
    (.binOp .add
      (.binOp .mul (b1_bit 4) (svU32 10))
      (.binOp .mul (.binOp .add (b1_bit 5) (b1_bit 6)) (svU32 15)))
    (.binOp .mul (b1_bit 7) (svU32 5))
private noncomputable def b1_cond : SymValV2 :=
  .binOp .eq (.binOp .bitAnd b1_m (svU32 15)) (svU32 0)
private noncomputable def b1_strong : SymValV2 :=
  .binOp .mul
    (.binOp .add (.binOp .add (.binOp .add (b1_bit 0) (b1_bit 1)) (b1_bit 2)) (b1_bit 3))
    (svU32 40)
private noncomputable def b1_sum : SymValV2 := .binOp .add b1_strong b1_op
private noncomputable def b1_gt : SymValV2 := .binOp .gt b1_sum (svU32 100)

private noncomputable def cut1Res : Except SymErrV2 SymTreeV2 :=
  symExecTreeV2 Captured.body_1 { cutBlocks := [2] } 90
    (initSymFrameV2 1 Captured.body_1) []

private noncomputable def checkBody1Split (res : Except SymErrV2 SymTreeV2) : Bool :=
  match res with
  | .ok (.splitBool c o1 (.cutBlock 2 fr o2) (.ret (.int .i32 false) vRet o3 .entry)) =>
    symValEq c b1_cond && checkU32Obs o1 && checkU32Obs o2 &&
    symValEq vRet b1_op && checkU32Obs o3 &&
    (fr.defId == 1) && (fr.blockIdx == 2) && (fr.stmtIdx == 0) &&
    symMemIsEntry fr.mem &&
    BinChunkTree.wf fr.locals &&
    checkU32SlotList (BinChunkTree.toList fr.locals) &&
    match symExecFromCutStepV2 Captured.body_1 SymCutConfigV2.empty 90 fr [] with
    | .ok (.splitBool c2 o4 (.ret (.int .i32 false) vf o5 .entry) (.ret (.int .i32 false) vt o6 .entry)) =>
      symValEq c2 b1_gt && checkU32Obs o4 &&
      symValEq vf b1_sum && checkU32Obs o5 &&
      symValEq vt (svU32 100) && checkU32Obs o6
    | _ => false
  | _ => false

private theorem body1_sym_valid : checkBody1Split cut1Res = true := rfl

private theorem eval_b1_bit {s k : Nat} (hs : s < 4294967296) (hk : k < 8)
    (base : MemoryState) :
    (b1_bit k).evalFrom [Spec.u32Val s] base =
      some (Spec.u32Val (if s.testBit k then 1 else 0)) := by
  have hmLt : Nat.land s 255 < 4294967296 :=
    Nat.lt_of_le_of_lt (Anneal.NatBitwise.land_le_left s 255) hs
  have hmEval : b1_m.evalFrom [Spec.u32Val s] base = some (Spec.u32Val (Nat.land s 255)) :=
    sym_eval_binOp rfl (svU32_eval _ _ 255) (eval_bitAnd_u32 hs (by decide))
  cases k with
  | zero =>
    change (SymValV2.binOp .bitAnd b1_m (svU32 1)).evalFrom [Spec.u32Val s] base = _
    have h0 := sym_eval_binOp hmEval (svU32_eval _ _ 1) (eval_bitAnd_u32 hmLt (by decide))
    rw [h0]
    have hBit : Nat.land (Nat.land s 255) 1 = if s.testBit 0 then 1 else 0 := by
      have h1 := nat_land_shr_one_eq_testBit (Nat.land s 255) 0
      rw [nat_land_255_testBit (by decide)] at h1
      exact h1
    rw [hBit]
  | succ k' =>
    change (SymValV2.binOp .bitAnd (.binOp .shr b1_m (svI32 (k' + 1))) (svU32 1)).evalFrom [Spec.u32Val s] base = _
    have hShrLt : Nat.shiftRight (Nat.land s 255) (k' + 1) < 4294967296 :=
      Nat.lt_of_le_of_lt (Nat.shiftRight_le _ _) hmLt
    have hShr := sym_eval_binOp hmEval (svI32_eval _ _ (k' + 1))
      (eval_shr_u32_signed hmLt (Nat.lt_trans hk (by decide)))
    have hAnd := sym_eval_binOp hShr (svU32_eval _ _ 1) (eval_bitAnd_u32 hShrLt (by decide))
    rw [hAnd]
    have hBit := nat_land_shr_one_eq_testBit (Nat.land s 255) (k' + 1)
    rw [nat_land_255_testBit hk] at hBit
    rw [hBit]

private theorem b1_op_nat_eq (s : Nat) :
    (if s.testBit 4 then 1 else 0) * 10 +
      ((if s.testBit 5 then 1 else 0) + (if s.testBit 6 then 1 else 0)) * 15 +
      (if s.testBit 7 then 1 else 0) * 5 =
    (if s.testBit 4 then 10 else 0) + (if s.testBit 5 then 15 else 0) +
      (if s.testBit 6 then 15 else 0) + (if s.testBit 7 then 5 else 0) := by
  cases s.testBit 4 <;> cases s.testBit 5 <;> cases s.testBit 6 <;> cases s.testBit 7 <;> rfl

private theorem b1_strong_nat_eq (s : Nat) :
    ((if s.testBit 0 then 1 else 0) + (if s.testBit 1 then 1 else 0) +
      (if s.testBit 2 then 1 else 0) + (if s.testBit 3 then 1 else 0)) * 40 =
    (if s.testBit 0 then 40 else 0) + (if s.testBit 1 then 40 else 0) +
      (if s.testBit 2 then 40 else 0) + (if s.testBit 3 then 40 else 0) := by
  cases s.testBit 0 <;> cases s.testBit 1 <;> cases s.testBit 2 <;> cases s.testBit 3 <;> rfl

private theorem b1_bits03_false_of_land15 {s : Nat}
    (h : Nat.land (Nat.land s 255) 15 = 0) :
    s.testBit 0 = false ∧ s.testBit 1 = false ∧ s.testBit 2 = false ∧ s.testBit 3 = false := by
  have hk : ∀ k, k < 4 → s.testBit k = false := by
    intro k hk4
    have hZ := congrArg (fun x => x.testBit k) h
    rw [Anneal.NatBitwise.testBit_land, nat_land_255_testBit (Nat.lt_trans hk4 (by decide)),
        Anneal.NatBitwise.zero_testBit] at hZ
    have h15 : (15 : Nat).testBit k = true := by
      match k with | 0 | 1 | 2 | 3 => rfl | k' + 4 => exact False.elim (Nat.not_lt_zero k' (Nat.lt_of_add_lt_add_right hk4))
    rw [h15, Bool.and_true] at hZ
    exact hZ
  exact ⟨hk 0 (by decide), hk 1 (by decide), hk 2 (by decide), hk 3 (by decide)⟩

private theorem body1_exact (s : Nat) (cm : CallerMemory)
    (hs : s < 4294967296) (hCM : validCallerMemory cm = true) :
    WellFormedV2 (entryProgForBody Captured.program 1)
      { args := [Spec.u32Val s], callerMem := cm } ∧
    Spec.exactReturnV2 Captured.program 1 [Spec.u32Val s] cm
      (Spec.signalScoreModel s) := by
  let args : List Val := [Spec.u32Val s]
  let q : Query := { args := args, callerMem := cm }
  let base := entryMemoryWithCaller cm
  let p := entryProgForBody Captured.program 1
  let post : TerminalOut → Prop := fun o => o = Spec.retU32 (Spec.signalScoreModel s) cm
  have hChkS := checkValV2_u32 hs
  have hValid : ValidEntryArgsV2 Captured.body_1 q := by
    refine ⟨hCM, ?_, rfl, rfl, rfl⟩
    exact checkArgsMatchV2_cons_iff.mpr ⟨Spec.u32Val s, [], rfl, hChkS, rfl⟩
  have hArgLen : ∀ i, i < Captured.body_1.argumentCount →
      ∃ v, Trusted.MirSemantics.getElem? q.args i = some v := by
    intro i hi
    match i with
    | 0 => exact ⟨Spec.u32Val s, rfl⟩
    | i' + 1 => exact False.elim (Nat.not_lt_zero i' (Nat.lt_of_add_lt_add_right hi))
  -- Evaluate b1_m, b1_cond, b1_op, b1_strong, b1_sum, b1_gt cleanly
  have hmLt : Nat.land s 255 < 4294967296 :=
    Nat.lt_of_le_of_lt (Anneal.NatBitwise.land_le_left s 255) hs
  have hmEval : b1_m.evalFrom args base = some (Spec.u32Val (Nat.land s 255)) :=
    sym_eval_binOp rfl (svU32_eval _ _ 255) (eval_bitAnd_u32 hs (by decide))
  have hm15Lt : Nat.land (Nat.land s 255) 15 < 4294967296 :=
    Nat.lt_of_le_of_lt (Anneal.NatBitwise.land_le_left _ 15) hmLt
  have hCondEval : b1_cond.evalFrom args base =
      some (.bool (decide (Nat.land (Nat.land s 255) 15 = 0))) :=
    sym_eval_binOp
      (sym_eval_binOp hmEval (svU32_eval _ _ 15) (eval_bitAnd_u32 hmLt (by decide)))
      (svU32_eval _ _ 0) (eval_eq_u32 hm15Lt (by decide))
  let opNat :=
    (if s.testBit 4 then 10 else 0) + (if s.testBit 5 then 15 else 0) +
    (if s.testBit 6 then 15 else 0) + (if s.testBit 7 then 5 else 0)
  have hOpLe : opNat ≤ 45 := by
    unfold opNat; cases s.testBit 4 <;> cases s.testBit 5 <;> cases s.testBit 6 <;> cases s.testBit 7 <;> decide
  have hOpEval : b1_op.evalFrom args base = some (Spec.u32Val opNat) := by
    have hb4 := eval_b1_bit hs (k := 4) (by decide) base
    have hb5 := eval_b1_bit hs (k := 5) (by decide) base
    have hb6 := eval_b1_bit hs (k := 6) (by decide) base
    have hb7 := eval_b1_bit hs (k := 7) (by decide) base
    have ht4 := sym_eval_binOp hb4 (svU32_eval _ _ 10)
      (eval_mul_u32 (by cases s.testBit 4 <;> decide) (by decide) (by cases s.testBit 4 <;> decide))
    have h56 := sym_eval_binOp hb5 hb6
      (eval_add_u32 (by cases s.testBit 5 <;> decide) (by cases s.testBit 6 <;> decide) (by cases s.testBit 5 <;> cases s.testBit 6 <;> decide))
    have ht56 := sym_eval_binOp h56 (svU32_eval _ _ 15)
      (eval_mul_u32 (by cases s.testBit 5 <;> cases s.testBit 6 <;> decide) (by decide) (by cases s.testBit 5 <;> cases s.testBit 6 <;> decide))
    have h456 := sym_eval_binOp ht4 ht56
      (eval_add_u32 (by cases s.testBit 4 <;> decide) (by cases s.testBit 5 <;> cases s.testBit 6 <;> decide) (by cases s.testBit 4 <;> cases s.testBit 5 <;> cases s.testBit 6 <;> decide))
    have ht7 := sym_eval_binOp hb7 (svU32_eval _ _ 5)
      (eval_mul_u32 (by cases s.testBit 7 <;> decide) (by decide) (by cases s.testBit 7 <;> decide))
    have hAll := sym_eval_binOp h456 ht7
      (eval_add_u32 (by cases s.testBit 4 <;> cases s.testBit 5 <;> cases s.testBit 6 <;> decide) (by cases s.testBit 7 <;> decide) (by cases s.testBit 4 <;> cases s.testBit 5 <;> cases s.testBit 6 <;> cases s.testBit 7 <;> decide))
    rw [b1_op_nat_eq s] at hAll
    exact hAll
  let strNat :=
    (if s.testBit 0 then 40 else 0) + (if s.testBit 1 then 40 else 0) +
    (if s.testBit 2 then 40 else 0) + (if s.testBit 3 then 40 else 0)
  have hStrLe : strNat ≤ 160 := by
    unfold strNat; cases s.testBit 0 <;> cases s.testBit 1 <;> cases s.testBit 2 <;> cases s.testBit 3 <;> decide
  have hStrEval : b1_strong.evalFrom args base = some (Spec.u32Val strNat) := by
    have hb0 := eval_b1_bit hs (k := 0) (by decide) base
    have hb1 := eval_b1_bit hs (k := 1) (by decide) base
    have hb2 := eval_b1_bit hs (k := 2) (by decide) base
    have hb3 := eval_b1_bit hs (k := 3) (by decide) base
    have h01 := sym_eval_binOp hb0 hb1
      (eval_add_u32 (by cases s.testBit 0 <;> decide) (by cases s.testBit 1 <;> decide) (by cases s.testBit 0 <;> cases s.testBit 1 <;> decide))
    have h012 := sym_eval_binOp h01 hb2
      (eval_add_u32 (by cases s.testBit 0 <;> cases s.testBit 1 <;> decide) (by cases s.testBit 2 <;> decide) (by cases s.testBit 0 <;> cases s.testBit 1 <;> cases s.testBit 2 <;> decide))
    have h0123 := sym_eval_binOp h012 hb3
      (eval_add_u32 (by cases s.testBit 0 <;> cases s.testBit 1 <;> cases s.testBit 2 <;> decide) (by cases s.testBit 3 <;> decide) (by cases s.testBit 0 <;> cases s.testBit 1 <;> cases s.testBit 2 <;> cases s.testBit 3 <;> decide))
    have hMul := sym_eval_binOp h0123 (svU32_eval _ _ 40)
      (eval_mul_u32 (by cases s.testBit 0 <;> cases s.testBit 1 <;> cases s.testBit 2 <;> cases s.testBit 3 <;> decide) (by decide) (by cases s.testBit 0 <;> cases s.testBit 1 <;> cases s.testBit 2 <;> cases s.testBit 3 <;> decide))
    rw [b1_strong_nat_eq s] at hMul
    exact hMul
  have hRawEq : strNat + opNat = Spec.signalRawWeight s := by
    unfold strNat opNat Spec.signalRawWeight
    simp [Nat.add_assoc]
  have hRawLt : Spec.signalRawWeight s < 4294967296 := by
    rw [← hRawEq]
    exact Nat.lt_of_le_of_lt (Nat.add_le_add hStrLe hOpLe) (by decide)
  have hSumEval : b1_sum.evalFrom args base = some (Spec.u32Val (Spec.signalRawWeight s)) := by
    rw [← hRawEq]
    exact sym_eval_binOp hStrEval hOpEval
      (eval_add_u32 (Nat.lt_of_le_of_lt hStrLe (by decide)) (Nat.lt_of_le_of_lt hOpLe (by decide))
        (by rw [hRawEq]; exact hRawLt))
  have hGtEval : b1_gt.evalFrom args base = some (.bool (decide (100 < Spec.signalRawWeight s))) :=
    sym_eval_binOp hSumEval (svU32_eval _ _ 100) (eval_gt_u32 hRawLt (by decide))
  -- Unpack the verified symbolic execution result `cut1Res`
  have hChk := body1_sym_valid
  cases hCut : cut1Res with
  | error _ => rw [hCut] at hChk; cases hChk
  | ok tree =>
    rw [hCut] at hChk
    cases tree with
    | splitBool c o1 tF tT =>
      cases tF with
      | cutBlock bb fr o2 =>
        have hbb2 : bb = 2 := by
          cases bb with
          | zero => cases hChk
          | succ b1 =>
            cases b1 with
            | zero => cases hChk
            | succ b2 =>
              cases b2 with
              | zero => rfl
              | succ _ => cases hChk
        subst hbb2
        cases tT with
        | ret retTy vRet o3 memRet =>
          cases retTy with
          | int rw_ rsg =>
            cases rw_ with
            | i32 =>
              cases rsg with
              | false =>
                cases memRet with
                | entry =>
                  change (symValEq c b1_cond && checkU32Obs o1 && checkU32Obs o2 &&
                    symValEq vRet b1_op && checkU32Obs o3 &&
                    (fr.defId == 1) && (fr.blockIdx == 2) && (fr.stmtIdx == 0) &&
                    symMemIsEntry fr.mem &&
                    BinChunkTree.wf fr.locals &&
                    checkU32SlotList (BinChunkTree.toList fr.locals) &&
                    match symExecFromCutStepV2 Captured.body_1 SymCutConfigV2.empty 90 fr [] with
                    | .ok (.splitBool c2 o4 (.ret (.int .i32 false) vf o5 .entry) (.ret (.int .i32 false) vt o6 .entry)) =>
                      symValEq c2 b1_gt && checkU32Obs o4 &&
                      symValEq vf b1_sum && checkU32Obs o5 &&
                      symValEq vt (svU32 100) && checkU32Obs o6
                    | _ => false) = true at hChk
                  let ⟨hA11, hTailChk⟩ := bool_and_split hChk
                  cases hTail : symExecFromCutStepV2 Captured.body_1 SymCutConfigV2.empty 90 fr [] with
                  | error _ =>
                    rw [hTail] at hTailChk
                    cases hTailChk
                  | ok tailTree =>
                    rw [hTail] at hTailChk
                    cases tailTree with
                    | splitBool c2 o4 tf2 tt2 =>
                      cases tf2 with
                      | ret tyF vf o5 memF =>
                        cases tyF with
                        | int wf sf =>
                          cases wf with
                          | i32 =>
                            cases sf with
                            | false =>
                              cases memF with
                              | entry =>
                                cases tt2 with
                                | ret tyT vt o6 memT =>
                                  cases tyT with
                                  | int wt st =>
                                    cases wt with
                                    | i32 =>
                                      cases st with
                                      | false =>
                                        cases memT with
                                        | entry =>
                                          change (symValEq c2 b1_gt && checkU32Obs o4 &&
                                            symValEq vf b1_sum && checkU32Obs o5 &&
                                            symValEq vt (svU32 100) && checkU32Obs o6) = true at hTailChk
                                          -- Extract all boolean checks from `hA11` and `hTailChk`
                                          let ⟨hA10, hFrSlots⟩ := bool_and_split hA11
                                          let ⟨hA9, hFrWf⟩ := bool_and_split hA10
                                          let ⟨hA8, hMemB⟩ := bool_and_split hA9
                                          let ⟨hA7, hStmtB⟩ := bool_and_split hA8
                                          let ⟨hA6, hBlkB⟩ := bool_and_split hA7
                                          let ⟨hA5, hDefB⟩ := bool_and_split hA6
                                          let ⟨hA4, ho3⟩ := bool_and_split hA5
                                          let ⟨hA3, hvRetB⟩ := bool_and_split hA4
                                          let ⟨hA2, ho2⟩ := bool_and_split hA3
                                          let ⟨hcB, ho1⟩ := bool_and_split hA2
                                          have hcEq : c = b1_cond := symValEq_eq c b1_cond hcB
                                          have hvRetEq : vRet = b1_op := symValEq_eq vRet b1_op hvRetB
                                          have hDefEq : fr.defId = 1 := eq_of_beq hDefB
                                          have hBlkEq : fr.blockIdx = 2 := eq_of_beq hBlkB
                                          have hStmtEq : fr.stmtIdx = 0 := eq_of_beq hStmtB
                                          have hMemEq : fr.mem = .entry := symMemIsEntry_eq hMemB
                                          let ⟨hT5, ho6⟩ := bool_and_split hTailChk
                                          let ⟨hT4, hvtB⟩ := bool_and_split hT5
                                          let ⟨hT3, ho5⟩ := bool_and_split hT4
                                          let ⟨hT2, hvfB⟩ := bool_and_split hT3
                                          let ⟨hc2B, ho4⟩ := bool_and_split hT2
                                          have hc2Eq : c2 = b1_gt := symValEq_eq c2 b1_gt hc2B
                                          have hvfEq : vf = b1_sum := symValEq_eq vf b1_sum hvfB
                                          have hvtEq : vt = svU32 100 := symValEq_eq vt (svU32 100) hvtB
                                          -- Prove SymTreeHoldsV2 on tailTree
                                          have hTailHolds : SymTreeHoldsV2 p q post
                                              (fun _ _ _ => False) (fun _ _ _ _ _ _ => False)
                                              (.splitBool c2 o4 (.ret tyU32 vf o5 .entry) (.ret tyU32 vt o6 .entry)) := by
                                            subst hc2Eq; subst hvfEq; subst hvtEq
                                            refine ⟨checkU32Obs_sound hs base ho4,
                                              decide (100 < Spec.signalRawWeight s), hGtEval, ?hLe100, ?hGt100⟩
                                            · intro hF
                                              have hLe : Spec.signalRawWeight s ≤ 100 := Nat.le_of_not_lt (of_decide_eq_false hF)
                                              refine ⟨checkU32Obs_sound hs base ho5,
                                                base, Spec.u32Val (Spec.signalRawWeight s), rfl, hSumEval, rfl, rfl, ?_⟩
                                              rw [extractCallerMemory_entry cm hCM]
                                              unfold post Spec.signalScoreModel
                                              rw [nat_min_eq_left hLe]; rfl
                                            · intro hT
                                              have hGt : 100 < Spec.signalRawWeight s := of_decide_eq_true hT
                                              refine ⟨checkU32Obs_sound hs base ho6,
                                                base, Spec.u32Val 100, rfl, rfl, rfl, rfl, ?_⟩
                                              rw [extractCallerMemory_entry cm hCM]
                                              unfold post Spec.signalScoreModel
                                              rw [nat_min_eq_right (Nat.not_le_of_gt hGt)]; rfl
                                          -- Concretize fr.locals
                                          let ⟨lsFr, hLsFr⟩ := checkU32SlotList_concretize hs base hFrSlots
                                          have hConcFr : concretizeLocalsV2 args cm fr.locals = some lsFr := by
                                            unfold concretizeLocalsV2 concretizeLocalsV2From
                                            rw [binTreeToListMapOpt_eq_listMapOpt]
                                            exact hLsFr
                                          -- Chain BB 2 cutpoint via symExecFromCutStepV2_wpUntilOkV2
                                          have hRunTail : RunsV2 p post (stateV2 (frameV2 fr.defId fr.blockIdx fr.stmtIdx lsFr) cm base) := by
                                            have hWp := symExecFromCutStepV2_wpUntilOkV2 (p := p) (body := Captured.body_1)
                                              (q := q) (stop := RunsV2 p post) (post := post)
                                              hCM (fun _ _ _ h => False.elim h) (fun _ _ _ _ _ _ h => False.elim h)
                                              (by rw [hDefEq]; rfl) (by rw [hMemEq]; rfl) hFrWf hConcFr hTail hTailHolds
                                            exact wpUntilV2_to_runsV2 hWp (fun _ hR => hR)
                                          -- Prove SymTreeHoldsV2 on cut1Tree
                                          let onCut : BasicBlockId → FrameState → MemoryState → Prop :=
                                            fun _ frC msC => frC = frameV2 fr.defId fr.blockIdx fr.stmtIdx lsFr ∧ msC = base
                                          have hMainHolds : SymTreeHoldsV2 p q post onCut (fun _ _ _ _ _ _ => False)
                                              (.splitBool c o1 (.cutBlock 2 fr o2) (.ret tyU32 vRet o3 .entry)) := by
                                            subst hcEq; subst hvRetEq
                                            refine ⟨checkU32Obs_sound hs base ho1,
                                              decide (Nat.land (Nat.land s 255) 15 = 0), hCondEval, ?hStrongBranch, ?hBenignBranch⟩
                                            · intro _
                                              refine ⟨checkU32Obs_sound hs base ho2,
                                                base, frameV2 fr.defId fr.blockIdx fr.stmtIdx lsFr,
                                                by rw [hMemEq]; rfl, ?hFrC, ⟨rfl, rfl⟩⟩
                                              unfold SymFrameV2.concretizeFrom
                                              have hConcFr' : concretizeLocalsV2From q.args (entryMemoryWithCaller q.callerMem) fr.locals = some lsFr := hConcFr
                                              rw [hConcFr']
                                            · intro hZero
                                              have hL15 : Nat.land (Nat.land s 255) 15 = 0 := of_decide_eq_true hZero
                                              let ⟨hb0, hb1, hb2, hb3⟩ := b1_bits03_false_of_land15 hL15
                                              have hRawIsOp : Spec.signalRawWeight s = opNat := by
                                                unfold Spec.signalRawWeight opNat
                                                rw [hb0, hb1, hb2, hb3]
                                                simp [Nat.zero_add, Nat.add_assoc]
                                              have hScoreIsOp : Spec.signalScoreModel s = opNat := by
                                                unfold Spec.signalScoreModel
                                                rw [hRawIsOp, nat_min_eq_left (Nat.le_trans hOpLe (by decide))]
                                              refine ⟨checkU32Obs_sound hs base ho3,
                                                base, Spec.u32Val opNat, rfl, hOpEval, rfl, rfl, ?_⟩
                                              rw [extractCallerMemory_entry cm hCM]
                                              unfold post
                                              rw [hScoreIsOp]; rfl
                                          let ctx : BodyCtx := ⟨Captured.program, 1, Captured.body_1⟩
                                          have hInit := ctx.initStateV2_ok_frameV2 rfl rfl hValid rfl
                                          have hRuns := symExecTreeV2_sound hCM
                                            (fun _ _ _ ⟨hEqF, hEqM⟩ => by rw [hEqF, hEqM]; exact hRunTail)
                                            (fun _ _ _ _ _ _ h => False.elim h)
                                            (p := p) (body := Captured.body_1)
                                            rfl rfl (initSymFrameV2_locals_wf 1 Captured.body_1)
                                            (initSymFrameV2_concretize hArgLen) hCut hMainHolds
                                          let ⟨hWf, hPost, hNdiv, hBeh⟩ := not_diverges_of_exact hInit hRuns
                                          exact ⟨hWf, hPost, hNdiv, hBeh⟩
                                        | _ => cases hTailChk
                                      | true => cases hTailChk
                                    | _ => cases hTailChk
                                  | _ => cases hTailChk
                                | _ => cases hTailChk
                              | _ => cases hTailChk
                            | true => cases hTailChk
                          | _ => cases hTailChk
                        | _ => cases hTailChk
                      | _ => cases hTailChk
                    | _ => cases hTailChk
                | _ => cases hChk
              | true => cases hChk
            | _ => cases hChk
          | _ => cases hChk
        | _ => cases hChk
      | _ => cases hChk
    | _ => cases hChk

/-! # 6. Body 2 (`severity`) — Reflective `symExecTreeV2` Proof -/

private noncomputable def tree2 : SymTreeV2 :=
  .splitBool (.binOp .ge (.arg 0) (svU32 50))
    [.checkVal (.arg 0) tyU32, .checkVal (.binOp .ge (.arg 0) (svU32 50)) .bool]
    (.splitBool (.binOp .ge (.arg 0) (svU32 25))
      [.checkVal (.arg 0) tyU32, .checkVal (.binOp .ge (.arg 0) (svU32 25)) .bool]
      (.ret tyU32 (svU32 0) [.checkVal (svU32 0) tyU32])
      (.ret tyU32 (svU32 1) [.checkVal (svU32 1) tyU32]))
    (.ret tyU32 (svU32 2) [.checkVal (svU32 2) tyU32])

private theorem exec_tree2 :
    symExecTreeV2 Captured.body_2 SymCutConfigV2.empty 40
      (initSymFrameV2 2 Captured.body_2) [] = .ok tree2 := rfl

private theorem body2_exact (score : Nat) (cm : CallerMemory)
    (hs : score < 4294967296) (hCM : validCallerMemory cm = true) :
    WellFormedV2 (entryProgForBody Captured.program 2)
      { args := [Spec.u32Val score], callerMem := cm } ∧
    Spec.exactReturnV2 Captured.program 2 [Spec.u32Val score] cm
      (Spec.severityModel score) := by
  let args : List Val := [Spec.u32Val score]
  let q : Query := { args := args, callerMem := cm }
  let base := entryMemoryWithCaller cm
  have hChkS : checkValV2 (Spec.u32Val score) tyU32 = true := checkValV2_u32 hs
  have hValid : ValidEntryArgsV2 Captured.body_2 q := by
    refine ⟨hCM, ?_, rfl, rfl, rfl⟩
    exact checkArgsMatchV2_cons_iff.mpr ⟨Spec.u32Val score, [], rfl, hChkS, rfl⟩
  have hArgLen : ∀ i, i < Captured.body_2.argumentCount →
      ∃ v, Trusted.MirSemantics.getElem? q.args i = some v := by
    intro i hi
    match i with
    | 0 => exact ⟨Spec.u32Val score, rfl⟩
    | i' + 1 => exact False.elim (Nat.not_lt_zero i' (Nat.lt_of_add_lt_add_right hi))
  have hGe50 : (SymValV2.binOp .ge (.arg 0) (svU32 50)).evalFrom args base =
      some (.bool (decide (50 ≤ score))) :=
    sym_eval_binOp rfl rfl (eval_ge_u32 hs (by decide))
  have hGe25 : (SymValV2.binOp .ge (.arg 0) (svU32 25)).evalFrom args base =
      some (.bool (decide (25 ≤ score))) :=
    sym_eval_binOp rfl rfl (eval_ge_u32 hs (by decide))
  have hHolds : SymTreeHoldsV2 (entryProgForBody Captured.program 2) q
      (fun o => o = Spec.retU32 (Spec.severityModel score) cm)
      (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) tree2 := by
    refine ⟨⟨sym_checkVal_ok rfl hChkS, sym_checkVal_ok hGe50 rfl, True.intro⟩,
      decide (50 ≤ score), hGe50, ?hFalse50, ?hTrue50⟩
    · intro hF50
      have hLt50 : ¬ (50 ≤ score) := of_decide_eq_false hF50
      refine ⟨⟨sym_checkVal_ok rfl hChkS, sym_checkVal_ok hGe25 rfl, True.intro⟩,
        decide (25 ≤ score), hGe25, ?hFalse25, ?hTrue25⟩
      · intro hF25
        have hLt25 : ¬ (25 ≤ score) := of_decide_eq_false hF25
        refine ⟨⟨sym_checkVal_ok rfl (checkValV2_u32 (by decide)), True.intro⟩,
          base, Spec.u32Val 0, rfl, rfl, rfl, rfl, ?_⟩
        rw [extractCallerMemory_entry cm hCM]
        unfold Spec.severityModel
        rw [ite_eq_right hLt50, ite_eq_right hLt25]; rfl
      · intro hT25
        have hGe25' : 25 ≤ score := of_decide_eq_true hT25
        refine ⟨⟨sym_checkVal_ok rfl (checkValV2_u32 (by decide)), True.intro⟩,
          base, Spec.u32Val 1, rfl, rfl, rfl, rfl, ?_⟩
        rw [extractCallerMemory_entry cm hCM]
        unfold Spec.severityModel
        rw [ite_eq_right hLt50, ite_eq_left hGe25']; rfl
    · intro hT50
      have hGe50' : 50 ≤ score := of_decide_eq_true hT50
      refine ⟨⟨sym_checkVal_ok rfl (checkValV2_u32 (by decide)), True.intro⟩,
        base, Spec.u32Val 2, rfl, rfl, rfl, rfl, ?_⟩
      rw [extractCallerMemory_entry cm hCM]
      unfold Spec.severityModel
      rw [ite_eq_left hGe50']; rfl
  let ctx : BodyCtx := ⟨Captured.program, 2, Captured.body_2⟩
  have hInit := ctx.initStateV2_ok_frameV2 rfl rfl hValid rfl
  have hRuns := symExecTreeV2_sound hCM (fun _ _ _ h => False.elim h)
    (fun _ _ _ _ _ _ h => False.elim h) (p := entryProgForBody Captured.program 2)
    (body := Captured.body_2) rfl rfl (initSymFrameV2_locals_wf 2 Captured.body_2)
    (initSymFrameV2_concretize hArgLen) exec_tree2 hHolds
  let ⟨hWf, hPost, hNdiv, hBeh⟩ := not_diverges_of_exact hInit hRuns
  exact ⟨hWf, hPost, hNdiv, hBeh⟩

/-! # 7. Body 3 (`saturating_add_cap`) — `V2StepShield` + `CoreCall` Proof -/

private theorem intHostOverflow_false_of_lt {n : Nat} (hn : n < 8589934592) :
    intHostOverflow false (Int.ofNat n) = false := by
  unfold intHostOverflow
  have hNotNeg : ¬ (Int.ofNat n < 0) := fun h => nomatch h
  have hPow : (HPow.hPow (2 : Int) 128) = Int.ofNat (Nat.pow 2 128) := rfl
  have hLt128 : n < Nat.pow 2 128 := by
    have h64 : n < intWidthModulus .i64 := Nat.lt_trans hn (by decide)
    exact Nat.lt_of_lt_of_le h64 (intWidthModulus_le_pow_128 .i64)
  have hNotGe : ¬ (HPow.hPow (2 : Int) 128 ≤ Int.ofNat n) := by
    rw [hPow]
    intro hGe
    exact Nat.not_le_of_gt hLt128 ((int_ofNat_le_iff _ _).mp hGe)
  change (decide (Int.ofNat n < 0) || decide (HPow.hPow (2 : Int) 128 ≤ Int.ofNat n)) = false
  rw [decide_eq_false hNotNeg, decide_eq_false hNotGe]; rfl

private theorem saturateScalar_u32_add {a b : Nat}
    (ha : a < 4294967296) (hb : b < 4294967296) :
    saturateScalar .i32 false (Int.ofNat a + Int.ofNat b) =
      .ok ⟨.i32, false, BitVec.ofNat 128 (Nat.min (a + b) 4294967295)⟩ := by
  have hSumEq : Int.ofNat a + Int.ofNat b = Int.ofNat (a + b) := rfl
  rw [hSumEq]
  unfold saturateScalar truncateScalarWithHostOverflow
  rw [truncateScalar_unsigned_eq .i32 (Int.ofNat (a + b))]
  dsimp only
  have hHost : intHostOverflow false (Int.ofNat (a + b)) = false :=
    intHostOverflow_false_of_lt (Nat.add_lt_add ha hb)
  rw [hHost]
  have hBvToNat : (bvOfInt 128 (Int.ofNat (a + b))).toNat = a + b := by
    rw [bvOfInt_ofNat_toNat]
    have h64 : a + b < intWidthModulus .i64 := Nat.lt_trans (Nat.add_lt_add ha hb) (by decide)
    exact nat_mod_eq_of_lt (Nat.lt_of_lt_of_le h64 (intWidthModulus_le_pow_128 .i64))
  cases hLt : decide (a + b < 4294967296) with
  | true =>
    have hSumLt : a + b < 4294967296 := of_decide_eq_true hLt
    have hTruncEq : truncateBits .i32 (bvOfInt 128 (Int.ofNat (a + b))) =
        bvOfInt 128 (Int.ofNat (a + b)) := by
      apply truncateBits_of_toNat_lt
      rw [hBvToNat, u32_mod_eq]; exact hSumLt
    have hBne : (truncateBits .i32 (bvOfInt 128 (Int.ofNat (a + b))) !=
        bvOfInt 128 (Int.ofNat (a + b))) = false := by
      rw [hTruncEq]; exact bne_self_eq_false _
    rw [hBne]
    apply congrArg Except.ok
    apply congrArg (fun bv => ScalarVal.mk .i32 false bv)
    apply bitVec_eq_of_toNat_eq
    rw [hTruncEq, hBvToNat, nat_min_eq_left (Nat.le_of_lt_succ hSumLt), ofNat128_toNat hSumLt]
  | false =>
    have hGe : 4294967296 ≤ a + b := Nat.le_of_not_lt (of_decide_eq_false hLt)
    have hNe : truncateBits .i32 (bvOfInt 128 (Int.ofNat (a + b))) ≠
        bvOfInt 128 (Int.ofNat (a + b)) := by
      intro hEq
      have hTo := congrArg BitVec.toNat hEq
      rw [truncateBits_bvOfInt_ofNat_toNat, hBvToNat, u32_mod_eq] at hTo
      have hModLt : Nat.mod (a + b) 4294967296 < 4294967296 := Nat.mod_lt _ (by decide)
      rw [hTo] at hModLt
      exact Nat.not_le_of_gt hModLt hGe
    have hBne : (truncateBits .i32 (bvOfInt 128 (Int.ofNat (a + b))) !=
        bvOfInt 128 (Int.ofNat (a + b))) = true := by
      cases hEqB : (truncateBits .i32 (bvOfInt 128 (Int.ofNat (a + b))) ==
          bvOfInt 128 (Int.ofNat (a + b))) with
      | true => exact False.elim (hNe (eq_of_beq hEqB))
      | false =>
        change (! (truncateBits .i32 (bvOfInt 128 (Int.ofNat (a + b))) ==
          bvOfInt 128 (Int.ofNat (a + b)))) = true
        rw [hEqB]; rfl
    have hNotNeg : decide (Int.ofNat (a + b) < 0) = false :=
      decide_eq_false (fun h => nomatch h)
    rw [hBne, hNotNeg]
    rw [nat_min_eq_right (Nat.not_le_of_gt (Nat.lt_of_lt_of_le (by decide) hGe))]
    rfl

private theorem min_sat_eq_min {a b cap : Nat} (hcap : cap < 4294967296) :
    (if cap < Nat.min (a + b) 4294967295 then cap else Nat.min (a + b) 4294967295) =
      Spec.satAddCapModel a b cap := by
  unfold Spec.satAddCapModel
  have hCapLe : cap ≤ 4294967295 := Nat.le_of_lt_succ hcap
  cases h : decide (a + b ≤ 4294967295) with
  | true =>
    have hle : a + b ≤ 4294967295 := of_decide_eq_true h
    rw [nat_min_eq_left hle]
    cases hc : decide (cap < a + b) with
    | true =>
      have hlt : cap < a + b := of_decide_eq_true hc
      rw [ite_eq_left hlt, nat_min_eq_right (Nat.not_le_of_gt hlt)]
    | false =>
      have hge : a + b ≤ cap := Nat.le_of_not_lt (of_decide_eq_false hc)
      rw [ite_eq_right (of_decide_eq_false hc), nat_min_eq_left hge]
  | false =>
    have hgt : 4294967295 < a + b := Nat.lt_of_not_le (of_decide_eq_false h)
    rw [nat_min_eq_right (of_decide_eq_false h)]
    have hCapLtSum : cap < a + b := Nat.lt_of_le_of_lt hCapLe hgt
    rw [nat_min_eq_right (Nat.not_le_of_gt hCapLtSum)]
    cases hc : decide (cap < 4294967295) with
    | true => rw [ite_eq_left (of_decide_eq_true hc)]
    | false =>
      have hEq : cap = 4294967295 := Nat.le_antisymm hCapLe (Nat.le_of_not_lt (of_decide_eq_false hc))
      rw [ite_eq_right (of_decide_eq_false hc), hEq]

private theorem body3_exact (a b cap : Nat) (cm : CallerMemory)
    (ha : a < 4294967296) (hb : b < 4294967296) (hc : cap < 4294967296)
    (hCM : validCallerMemory cm = true) :
    WellFormedV2 (entryProgForBody Captured.program 3)
      { args := [Spec.u32Val a, Spec.u32Val b, Spec.u32Val cap], callerMem := cm } ∧
    Spec.exactReturnV2 Captured.program 3
      [Spec.u32Val a, Spec.u32Val b, Spec.u32Val cap] cm
      (Spec.satAddCapModel a b cap) := by
  let p := entryProgForBody Captured.program 3
  let q : Query := { args := [Spec.u32Val a, Spec.u32Val b, Spec.u32Val cap], callerMem := cm }
  let m := entryMemoryWithCaller cm
  let s := Nat.min (a + b) 4294967295
  have hsLt : s < 4294967296 :=
    Nat.lt_succ_of_le (nat_min_le_right (a + b) 4294967295)
  have hChkA := checkValV2_u32 ha
  have hChkB := checkValV2_u32 hb
  have hChkC := checkValV2_u32 hc
  have hChkS := checkValV2_u32 hsLt
  have hValid : ValidEntryArgsV2 Captured.body_3 q := by
    refine ⟨hCM, ?_, rfl, rfl, rfl⟩
    exact checkArgsMatchV2_cons_iff.mpr ⟨_, _, rfl, hChkA,
      checkArgsMatchV2_cons_iff.mpr ⟨_, _, rfl, hChkB,
        checkArgsMatchV2_cons_iff.mpr ⟨_, _, rfl, hChkC, rfl⟩⟩⟩
  let ctx : BodyCtx := ⟨Captured.program, 3, Captured.body_3⟩
  have hInit := ctx.initStateV2_ok_frameV2 rfl rfl hValid rfl
  let va := Spec.u32Val a
  let vb := Spec.u32Val b
  let vc := Spec.u32Val cap
  let vs := Spec.u32Val s
  let post : TerminalOut → Prop := fun o => o = Spec.retU32 (Spec.satAddCapModel a b cap) cm
  have hBB4 : ∀ (retN : Nat), retN = Spec.satAddCapModel a b cap →
      RunsV2 p post (stateV2 (frameV2 3 4 0
        [.immediate (some (Spec.u32Val retN)), .immediate (some va), .immediate (some vb),
         .immediate (some vc), .immediate (some vs), .dead, .dead, .immediate none, .dead, .dead]) cm m) := by
    intro retN hEqRet
    apply runsV2_step (evalStepV2_storageDead (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
    apply runsV2_step (evalStepV2_storageDead (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
    apply runsV2_done
      (evalStepV2_return_entry_ok (body := Captured.body_3) hCM rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl rfl)
    rw [hEqRet]; rfl
  have hRuns : RunsV2 p post (stateV2 (frameV2 3 0 0
      [.immediate none, .immediate (some va), .immediate (some vb), .immediate (some vc),
       .dead, .dead, .dead, .dead, .dead, .dead]) cm m) := by
    apply runsV2_step (evalStepV2_storageLive (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
    apply runsV2_step (evalStepV2_storageLive (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
    apply runsV2_step (evalStepV2_assign_local (body := Captured.body_3) rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok hChkA rfl rfl))
    apply runsV2_step (evalStepV2_storageLive (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
    apply runsV2_step (evalStepV2_assign_local (body := Captured.body_3) rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok hChkB rfl rfl))
    have hCoreCall : execCoreCallOpWithMemOutcome m (.numSaturatingAdd .i32 false)
        [(.int .i32 false, va), (.int .i32 false, vb)] (.int .i32 false) = .ok vs m := by
      change CoreCallOutcome.ofExcept
        (match saturateScalar .i32 false
            (decodeScalar ⟨.i32, false, BitVec.ofNat 128 a⟩ +
             decodeScalar ⟨.i32, false, BitVec.ofNat 128 b⟩) with
        | .error k => .error k
        | .ok sv => .ok (.scalar sv, m)) = .ok vs m
      rw [decodeScalar_unsigned_of_lt (ofNat128_lt_u32 ha),
          decodeScalar_unsigned_of_lt (ofNat128_lt_u32 hb),
          ofNat128_toNat ha, ofNat128_toNat hb,
          saturateScalar_u32_add ha hb]
      rfl
    have hWrS : writePlaceV2 Captured.body_3.locals
        [.immediate none, .immediate (some va), .immediate (some vb), .immediate (some vc),
         .immediate none, .immediate none, .immediate none, .dead, .dead, .dead]
        m ⟨4, []⟩ (.int .i32 false) vs =
        .ok ([.immediate none, .immediate (some va), .immediate (some vb), .immediate (some vc),
         .immediate (some vs), .immediate none, .immediate none, .dead, .dead, .dead], m) := by
      unfold writePlaceV2
      dsimp only [resolvePlaceDestV2]
      exact writePlaceDestV2_immediate_ok hChkS rfl rfl
    apply runsV2_step (evalStepV2_coreCall_ok (body := Captured.body_3) (callers := [])
      rfl rfl rfl rfl rfl rfl rfl rfl hCoreCall hWrS)
    apply runsV2_step (evalStepV2_storageDead (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
    apply runsV2_step (evalStepV2_storageDead (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
    apply runsV2_step (evalStepV2_storageLive (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
    apply runsV2_step (evalStepV2_storageLive (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
    apply runsV2_step (evalStepV2_assign_local (body := Captured.body_3) rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok hChkS rfl rfl))
    apply runsV2_step (evalStepV2_storageLive (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
    apply runsV2_step (evalStepV2_assign_local (body := Captured.body_3) rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok hChkC rfl rfl))
    let outLocals : List LocalSlot :=
      [.immediate none, .immediate (some va), .immediate (some vb), .immediate (some vc),
       .immediate (some vs), .dead, .dead, .immediate none, .immediate none, .immediate none]
    have hRvGt : evalRvalueV2 Captured.body_3.locals
        [.immediate none, .immediate (some va), .immediate (some vb), .immediate (some vc),
         .immediate (some vs), .dead, .dead, .immediate none, .immediate (some vs), .immediate (some vc)]
        m .bool (.binaryOp .gt (.move ⟨8, []⟩) (.move ⟨9, []⟩)) Captured.body_3.vtables =
        .ok (.bool (decide (cap < s)), outLocals, m) := by
      change (match evalBinOp .gt (Spec.u32Val s) (Spec.u32Val cap) with
        | Except.error k => Except.error k
        | Except.ok res => Except.ok (res, outLocals, m)) = _
      rw [eval_gt_u32 hsLt hc]
    apply runsV2_step (evalStepV2_assign_local (body := Captured.body_3) rfl rfl rfl rfl hRvGt
      (writePlaceDestV2_immediate_ok rfl rfl rfl))
    apply runsV2_switchInt_bool (body := Captured.body_3) (callers := [])
      rfl rfl rfl rfl rfl rfl
    · intro hTrue
      apply runsV2_step (evalStepV2_storageDead (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
      apply runsV2_step (evalStepV2_storageDead (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
      apply runsV2_step (evalStepV2_assign_local (body := Captured.body_3) rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hChkC rfl rfl))
      apply runsV2_step (evalStepV2_goto (body := Captured.body_3) rfl rfl rfl rfl rfl)
      have hEq := min_sat_eq_min (a := a) (b := b) hc
      rw [ite_eq_left (of_decide_eq_true hTrue)] at hEq
      exact hBB4 cap hEq
    · intro hFalse
      apply runsV2_step (evalStepV2_storageDead (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
      apply runsV2_step (evalStepV2_storageDead (body := Captured.body_3) rfl rfl rfl rfl rfl rfl rfl)
      apply runsV2_step (evalStepV2_assign_local (body := Captured.body_3) rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok hChkS rfl rfl))
      apply runsV2_step (evalStepV2_goto (body := Captured.body_3) rfl rfl rfl rfl rfl)
      have hEq := min_sat_eq_min (a := a) (b := b) hc
      rw [ite_eq_right (of_decide_eq_false hFalse)] at hEq
      exact hBB4 s hEq
  let ⟨hWf, hPost, hNdiv, hBeh⟩ := not_diverges_of_exact hInit hRuns
  exact ⟨hWf, hPost, hNdiv, hBeh⟩

/-! # 8. Body 4 (`audit_exit_code`) — Reflective `symExecTreeV2` Proof -/

private noncomputable def tree4 : SymTreeV2 :=
  .splitBool (.binOp .gt (.arg 0) (svU32 0))
    [.checkVal (.arg 0) tyU32, .checkVal (.binOp .gt (.arg 0) (svU32 0)) .bool]
    (.splitBool (.binOp .gt (.arg 2) (svU32 0))
      [.checkVal (.arg 2) tyU32, .checkVal (.binOp .gt (.arg 2) (svU32 0)) .bool]
      (.splitBool (.binOp .gt (.arg 1) (svU32 0))
        [.checkVal (.arg 1) tyU32, .checkVal (.binOp .gt (.arg 1) (svU32 0)) .bool]
        (.ret tyU32 (svU32 0) [.checkVal (svU32 0) tyU32])
        (.ret tyU32 (svU32 4) [.checkVal (svU32 4) tyU32]))
      (.ret tyU32 (svU32 3) [.checkVal (svU32 3) tyU32]))
    (.ret tyU32 (svU32 1) [.checkVal (svU32 1) tyU32])

private theorem exec_tree4 :
    symExecTreeV2 Captured.body_4 SymCutConfigV2.empty 60
      (initSymFrameV2 4 Captured.body_4) [] = .ok tree4 := rfl

private theorem body4_exact (h d inc : Nat) (cm : CallerMemory)
    (hh : h < 4294967296) (hd : d < 4294967296) (hi : inc < 4294967296)
    (hCM : validCallerMemory cm = true) :
    WellFormedV2 (entryProgForBody Captured.program 4)
      { args := [Spec.u32Val h, Spec.u32Val d, Spec.u32Val inc], callerMem := cm } ∧
    Spec.exactReturnV2 Captured.program 4
      [Spec.u32Val h, Spec.u32Val d, Spec.u32Val inc] cm
      (Spec.auditExitModel h d inc) := by
  let args : List Val := [Spec.u32Val h, Spec.u32Val d, Spec.u32Val inc]
  let q : Query := { args := args, callerMem := cm }
  let base := entryMemoryWithCaller cm
  have hChk0 := checkValV2_u32 hh
  have hChk1 := checkValV2_u32 hd
  have hChk2 := checkValV2_u32 hi
  have hValid : ValidEntryArgsV2 Captured.body_4 q := by
    refine ⟨hCM, ?_, rfl, rfl, rfl⟩
    exact checkArgsMatchV2_cons_iff.mpr ⟨_, _, rfl, hChk0,
      checkArgsMatchV2_cons_iff.mpr ⟨_, _, rfl, hChk1,
        checkArgsMatchV2_cons_iff.mpr ⟨_, _, rfl, hChk2, rfl⟩⟩⟩
  have hArgLen : ∀ i, i < Captured.body_4.argumentCount →
      ∃ v, Trusted.MirSemantics.getElem? q.args i = some v := by
    intro i hi'
    match i with
    | 0 => exact ⟨Spec.u32Val h, rfl⟩
    | 1 => exact ⟨Spec.u32Val d, rfl⟩
    | 2 => exact ⟨Spec.u32Val inc, rfl⟩
    | i' + 3 => exact False.elim (Nat.not_lt_zero i' (Nat.lt_of_add_lt_add_right hi'))
  have hGtH : (SymValV2.binOp .gt (.arg 0) (svU32 0)).evalFrom args base =
      some (.bool (decide (0 < h))) :=
    sym_eval_binOp rfl rfl (eval_gt_u32 hh (by decide))
  have hGtI : (SymValV2.binOp .gt (.arg 2) (svU32 0)).evalFrom args base =
      some (.bool (decide (0 < inc))) :=
    sym_eval_binOp rfl rfl (eval_gt_u32 hi (by decide))
  have hGtD : (SymValV2.binOp .gt (.arg 1) (svU32 0)).evalFrom args base =
      some (.bool (decide (0 < d))) :=
    sym_eval_binOp rfl rfl (eval_gt_u32 hd (by decide))
  have hHolds : SymTreeHoldsV2 (entryProgForBody Captured.program 4) q
      (fun o => o = Spec.retU32 (Spec.auditExitModel h d inc) cm)
      (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) tree4 := by
    refine ⟨⟨sym_checkVal_ok rfl hChk0, sym_checkVal_ok hGtH rfl, True.intro⟩,
      decide (0 < h), hGtH, ?hFH, ?hTH⟩
    · intro hFH
      have hnh : ¬ (0 < h) := of_decide_eq_false hFH
      refine ⟨⟨sym_checkVal_ok rfl hChk2, sym_checkVal_ok hGtI rfl, True.intro⟩,
        decide (0 < inc), hGtI, ?hFI, ?hTI⟩
      · intro hFI
        have hni : ¬ (0 < inc) := of_decide_eq_false hFI
        refine ⟨⟨sym_checkVal_ok rfl hChk1, sym_checkVal_ok hGtD rfl, True.intro⟩,
          decide (0 < d), hGtD, ?hFD, ?hTD⟩
        · intro hFD
          have hnd : ¬ (0 < d) := of_decide_eq_false hFD
          refine ⟨⟨sym_checkVal_ok rfl (checkValV2_u32 (by decide)), True.intro⟩,
            base, Spec.u32Val 0, rfl, rfl, rfl, rfl, ?_⟩
          rw [extractCallerMemory_entry cm hCM]
          unfold Spec.auditExitModel
          rw [ite_eq_right hnh, ite_eq_right hni, ite_eq_right hnd]; rfl
        · intro hTD
          have hd' : 0 < d := of_decide_eq_true hTD
          refine ⟨⟨sym_checkVal_ok rfl (checkValV2_u32 (by decide)), True.intro⟩,
            base, Spec.u32Val 4, rfl, rfl, rfl, rfl, ?_⟩
          rw [extractCallerMemory_entry cm hCM]
          unfold Spec.auditExitModel
          rw [ite_eq_right hnh, ite_eq_right hni, ite_eq_left hd']; rfl
      · intro hTI
        have hi' : 0 < inc := of_decide_eq_true hTI
        refine ⟨⟨sym_checkVal_ok rfl (checkValV2_u32 (by decide)), True.intro⟩,
          base, Spec.u32Val 3, rfl, rfl, rfl, rfl, ?_⟩
        rw [extractCallerMemory_entry cm hCM]
        unfold Spec.auditExitModel
        rw [ite_eq_right hnh, ite_eq_left hi']; rfl
    · intro hTH
      have hh' : 0 < h := of_decide_eq_true hTH
      refine ⟨⟨sym_checkVal_ok rfl (checkValV2_u32 (by decide)), True.intro⟩,
        base, Spec.u32Val 1, rfl, rfl, rfl, rfl, ?_⟩
      rw [extractCallerMemory_entry cm hCM]
      unfold Spec.auditExitModel
      rw [ite_eq_left hh']; rfl
  let ctx : BodyCtx := ⟨Captured.program, 4, Captured.body_4⟩
  have hInit := ctx.initStateV2_ok_frameV2 rfl rfl hValid rfl
  have hRuns := symExecTreeV2_sound hCM (fun _ _ _ h => False.elim h)
    (fun _ _ _ _ _ _ h => False.elim h) (p := entryProgForBody Captured.program 4)
    (body := Captured.body_4) rfl rfl (initSymFrameV2_locals_wf 4 Captured.body_4)
    (initSymFrameV2_concretize hArgLen) exec_tree4 hHolds
  let ⟨hWf, hPost, hNdiv, hBeh⟩ := not_diverges_of_exact hInit hRuns
  exact ⟨hWf, hPost, hNdiv, hBeh⟩

/-! # 9. Body 5 (`correlate_entity_signals`) — Reflective `symExecTreeV2` Proof -/

private noncomputable def b5_or1 : SymValV2 := .binOp .bitOr (.arg 0) (.arg 1)
private noncomputable def b5_or2 : SymValV2 := .binOp .bitOr b5_or1 (.arg 2)
private noncomputable def b5_res : SymValV2 := .binOp .bitAnd b5_or2 (svU32 255)

private noncomputable def tree5 : SymTreeV2 :=
  .ret tyU32 b5_res [
    .checkVal (.arg 0) tyU32,
    .checkVal (.arg 1) tyU32,
    .checkVal b5_or1 tyU32,
    .checkVal (.arg 2) tyU32,
    .checkVal b5_or2 tyU32,
    .checkVal b5_res tyU32
  ]

private theorem exec_tree5 :
    symExecTreeV2 Captured.body_5 SymCutConfigV2.empty 40
      (initSymFrameV2 5 Captured.body_5) [] = .ok tree5 := rfl

private theorem body5_exact (l pr t : Nat) (cm : CallerMemory)
    (hl : l < 4294967296) (hp : pr < 4294967296) (ht : t < 4294967296)
    (hCM : validCallerMemory cm = true) :
    WellFormedV2 (entryProgForBody Captured.program 5)
      { args := [Spec.u32Val l, Spec.u32Val pr, Spec.u32Val t], callerMem := cm } ∧
    Spec.exactReturnV2 Captured.program 5
      [Spec.u32Val l, Spec.u32Val pr, Spec.u32Val t] cm
      (Spec.correlateModel l pr t) := by
  let args : List Val := [Spec.u32Val l, Spec.u32Val pr, Spec.u32Val t]
  let q : Query := { args := args, callerMem := cm }
  let base := entryMemoryWithCaller cm
  have hChk0 := checkValV2_u32 hl
  have hChk1 := checkValV2_u32 hp
  have hChk2 := checkValV2_u32 ht
  have hValid : ValidEntryArgsV2 Captured.body_5 q := by
    refine ⟨hCM, ?_, rfl, rfl, rfl⟩
    exact checkArgsMatchV2_cons_iff.mpr ⟨_, _, rfl, hChk0,
      checkArgsMatchV2_cons_iff.mpr ⟨_, _, rfl, hChk1,
        checkArgsMatchV2_cons_iff.mpr ⟨_, _, rfl, hChk2, rfl⟩⟩⟩
  have hArgLen : ∀ i, i < Captured.body_5.argumentCount →
      ∃ v, Trusted.MirSemantics.getElem? q.args i = some v := by
    intro i hi'
    match i with
    | 0 => exact ⟨Spec.u32Val l, rfl⟩
    | 1 => exact ⟨Spec.u32Val pr, rfl⟩
    | 2 => exact ⟨Spec.u32Val t, rfl⟩
    | i' + 3 => exact False.elim (Nat.not_lt_zero i' (Nat.lt_of_add_lt_add_right hi'))
  have hOr1Lt : Nat.lor l pr < 4294967296 := Anneal.NatBitwise.lor_lt_two_pow (w := 32) hl hp
  have hOr2Lt : Nat.lor (Nat.lor l pr) t < 4294967296 := Anneal.NatBitwise.lor_lt_two_pow (w := 32) hOr1Lt ht
  have hResLt : Spec.correlateModel l pr t < 4294967296 :=
    Nat.lt_trans (Nat.lt_of_le_of_lt (Anneal.NatBitwise.land_le_right _ 255) (by decide : 255 < 256))
      (by decide : 256 < 4294967296)
  have hE1 : b5_or1.evalFrom args base = some (Spec.u32Val (Nat.lor l pr)) :=
    sym_eval_binOp rfl rfl (eval_bitOr_u32 hl hp)
  have hE2 : b5_or2.evalFrom args base = some (Spec.u32Val (Nat.lor (Nat.lor l pr) t)) :=
    sym_eval_binOp hE1 rfl (eval_bitOr_u32 hOr1Lt ht)
  have hE3 : b5_res.evalFrom args base = some (Spec.u32Val (Spec.correlateModel l pr t)) :=
    sym_eval_binOp hE2 rfl (eval_bitAnd_u32 hOr2Lt (by decide))
  have hHolds : SymTreeHoldsV2 (entryProgForBody Captured.program 5) q
      (fun o => o = Spec.retU32 (Spec.correlateModel l pr t) cm)
      (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) tree5 := by
    refine ⟨?obs, base, Spec.u32Val (Spec.correlateModel l pr t), rfl, hE3, rfl, rfl, ?post⟩
    · exact ⟨sym_checkVal_ok rfl hChk0,
        sym_checkVal_ok rfl hChk1,
        sym_checkVal_ok hE1 (checkValV2_u32 hOr1Lt),
        sym_checkVal_ok rfl hChk2,
        sym_checkVal_ok hE2 (checkValV2_u32 hOr2Lt),
        sym_checkVal_ok hE3 (checkValV2_u32 hResLt),
        True.intro⟩
    · rw [extractCallerMemory_entry cm hCM]; rfl
  let ctx : BodyCtx := ⟨Captured.program, 5, Captured.body_5⟩
  have hInit := ctx.initStateV2_ok_frameV2 rfl rfl hValid rfl
  have hRuns := symExecTreeV2_sound hCM (fun _ _ _ h => False.elim h)
    (fun _ _ _ _ _ _ h => False.elim h) (p := entryProgForBody Captured.program 5)
    (body := Captured.body_5) rfl rfl (initSymFrameV2_locals_wf 5 Captured.body_5)
    (initSymFrameV2_concretize hArgLen) exec_tree5 hHolds
  let ⟨hWf, hPost, hNdiv, hBeh⟩ := not_diverges_of_exact hInit hRuns
  exact ⟨hWf, hPost, hNdiv, hBeh⟩

/-! # 10. Top-Level Whole-Crate Verification Theorem (`Proof.verify`) -/

private theorem crateProperty_holds : Spec.crateProperty Captured.program :=
  ⟨fun u k pr n cm hCM => (body0_exact u k pr n cm hCM).2,
   fun s cm hs hCM => (body1_exact s cm hs hCM).2,
   fun sc cm hs hCM => (body2_exact sc cm hs hCM).2,
   fun a b cap cm ha hb hc hCM => (body3_exact a b cap cm ha hb hc hCM).2,
   fun h d inc cm hh hd hi hCM => (body4_exact h d inc cm hh hd hi hCM).2,
   fun l pr t cm hl hp ht hCM => (body5_exact l pr t cm hl hp ht hCM).2,
   policy_invariants_holds⟩

public theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?bodies, crateProperty_holds⟩
  intro defId body hFound
  cases defId with
  | zero =>
    have hEq : Captured.body_0 = body := Option.some.inj hFound
    subst hEq
    refine ⟨hFound, rfl, fun q hValid _ => ?_⟩
    cases q with
    | mk args cm =>
      let ⟨v0, r0, hr0, hc0, hm0⟩ := checkArgsMatchV2_cons_iff.mp hValid.2.1
      let ⟨v1, r1, hr1, hc1, hm1⟩ := checkArgsMatchV2_cons_iff.mp hm0
      let ⟨v2, r2, hr2, hc2, hm2⟩ := checkArgsMatchV2_cons_iff.mp hm1
      let ⟨v3, r3, hr3, hc3, hm3⟩ := checkArgsMatchV2_cons_iff.mp hm2
      have hNil : r3 = [] := checkArgsMatchV2_nil_iff.mp hm3
      let ⟨u, hu⟩ := checkValV2_bool_iff.mp hc0
      let ⟨k, hk⟩ := checkValV2_bool_iff.mp hc1
      let ⟨pr, hp⟩ := checkValV2_bool_iff.mp hc2
      let ⟨n, hn⟩ := checkValV2_bool_iff.mp hc3
      subst hNil; subst hr3; subst hr2; subst hr1; subst hr0
      subst hu; subst hk; subst hp; subst hn
      exact (body0_exact u k pr n cm hValid.1).1
  | succ id1 =>
    cases id1 with
    | zero =>
      have hEq : Captured.body_1 = body := Option.some.inj hFound
      subst hEq
      refine ⟨hFound, rfl, fun q hValid _ => ?_⟩
      cases q with
      | mk args cm =>
        let ⟨v0, r0, hr0, hc0, hm0⟩ := checkArgsMatchV2_cons_iff.mp hValid.2.1
        have hNil : r0 = [] := checkArgsMatchV2_nil_iff.mp hm0
        let ⟨s, hs, hEqV⟩ := u32Val_of_checkVal hc0
        subst hNil; subst hr0; subst hEqV
        exact (body1_exact s cm hs hValid.1).1
    | succ id2 =>
      cases id2 with
      | zero =>
        have hEq : Captured.body_2 = body := Option.some.inj hFound
        subst hEq
        refine ⟨hFound, rfl, fun q hValid _ => ?_⟩
        cases q with
        | mk args cm =>
          let ⟨v0, r0, hr0, hc0, hm0⟩ := checkArgsMatchV2_cons_iff.mp hValid.2.1
          have hNil : r0 = [] := checkArgsMatchV2_nil_iff.mp hm0
          let ⟨sc, hsc, hEqV⟩ := u32Val_of_checkVal hc0
          subst hNil; subst hr0; subst hEqV
          exact (body2_exact sc cm hsc hValid.1).1
      | succ id3 =>
        cases id3 with
        | zero =>
          have hEq : Captured.body_3 = body := Option.some.inj hFound
          subst hEq
          refine ⟨hFound, rfl, fun q hValid _ => ?_⟩
          cases q with
          | mk args cm =>
            let ⟨v0, r0, hr0, hc0, hm0⟩ := checkArgsMatchV2_cons_iff.mp hValid.2.1
            let ⟨v1, r1, hr1, hc1, hm1⟩ := checkArgsMatchV2_cons_iff.mp hm0
            let ⟨v2, r2, hr2, hc2, hm2⟩ := checkArgsMatchV2_cons_iff.mp hm1
            have hNil : r2 = [] := checkArgsMatchV2_nil_iff.mp hm2
            let ⟨a, ha, hEq0⟩ := u32Val_of_checkVal hc0
            let ⟨b, hb, hEq1⟩ := u32Val_of_checkVal hc1
            let ⟨c, hc, hEq2⟩ := u32Val_of_checkVal hc2
            subst hNil; subst hr2; subst hr1; subst hr0
            subst hEq0; subst hEq1; subst hEq2
            exact (body3_exact a b c cm ha hb hc hValid.1).1
        | succ id4 =>
          cases id4 with
          | zero =>
            have hEq : Captured.body_4 = body := Option.some.inj hFound
            subst hEq
            refine ⟨hFound, rfl, fun q hValid _ => ?_⟩
            cases q with
            | mk args cm =>
              let ⟨v0, r0, hr0, hc0, hm0⟩ := checkArgsMatchV2_cons_iff.mp hValid.2.1
              let ⟨v1, r1, hr1, hc1, hm1⟩ := checkArgsMatchV2_cons_iff.mp hm0
              let ⟨v2, r2, hr2, hc2, hm2⟩ := checkArgsMatchV2_cons_iff.mp hm1
              have hNil : r2 = [] := checkArgsMatchV2_nil_iff.mp hm2
              let ⟨h, hh, hEq0⟩ := u32Val_of_checkVal hc0
              let ⟨d, hd, hEq1⟩ := u32Val_of_checkVal hc1
              let ⟨inc, hi, hEq2⟩ := u32Val_of_checkVal hc2
              subst hNil; subst hr2; subst hr1; subst hr0
              subst hEq0; subst hEq1; subst hEq2
              exact (body4_exact h d inc cm hh hd hi hValid.1).1
          | succ id5 =>
            cases id5 with
            | zero =>
              have hEq : Captured.body_5 = body := Option.some.inj hFound
              subst hEq
              refine ⟨hFound, rfl, fun q hValid _ => ?_⟩
              cases q with
              | mk args cm =>
                let ⟨v0, r0, hr0, hc0, hm0⟩ := checkArgsMatchV2_cons_iff.mp hValid.2.1
                let ⟨v1, r1, hr1, hc1, hm1⟩ := checkArgsMatchV2_cons_iff.mp hm0
                let ⟨v2, r2, hr2, hc2, hm2⟩ := checkArgsMatchV2_cons_iff.mp hm1
                have hNil : r2 = [] := checkArgsMatchV2_nil_iff.mp hm2
                let ⟨l, hl, hEq0⟩ := u32Val_of_checkVal hc0
                let ⟨pr, hp, hEq1⟩ := u32Val_of_checkVal hc1
                let ⟨t, ht, hEq2⟩ := u32Val_of_checkVal hc2
                subst hNil; subst hr2; subst hr1; subst hr0
                subst hEq0; subst hEq1; subst hEq2
                exact (body5_exact l pr t cm hl hp ht hValid.1).1
            | succ _ => cases hFound

end Proof
