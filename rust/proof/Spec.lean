module
prelude
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

/-! # Independent Mathematical & Security Policy Models for `mac-watchdog-kernel`

These definitions state the intended security policy in pure `Nat` arithmetic,
independent of Rust control flow and MIR AST syntax.
-/

def u32Val (n : Nat) : Val :=
  .scalar ⟨.i32, false, BitVec.ofNat 128 n⟩

def retU32 (n : Nat) (cm : CallerMemory) : TerminalOut :=
  .returned ⟨u32Val n, cm⟩

def boolNat (b : Bool) : Nat :=
  if b then 1 else 0

/-- Core 4-flag risk score model:
`unusual_path` (+50), `keep_alive` (+5), `privacy_grant` (+25), `network` (+15). -/
def riskScoreModel (u k p n : Bool) : Nat :=
  50 * boolNat u + 5 * boolNat k + 25 * boolNat p + 15 * boolNat n

/-- Raw unclamped weight over the 8 forensic signal bits (defined via `Nat.testBit`). -/
def signalRawWeight (s : Nat) : Nat :=
  (if s.testBit 0 then 40 else 0) +
  (if s.testBit 1 then 40 else 0) +
  (if s.testBit 2 then 40 else 0) +
  (if s.testBit 3 then 40 else 0) +
  (if s.testBit 4 then 10 else 0) +
  (if s.testBit 5 then 15 else 0) +
  (if s.testBit 6 then 15 else 0) +
  (if s.testBit 7 then 5 else 0)

/-- Clamped 8-bit forensic signal risk score (`<= 100`). -/
def signalScoreModel (s : Nat) : Nat :=
  Nat.min (signalRawWeight s) 100

/-- Discrete severity tier: `0` (low, `< 25`), `1` (medium, `25..49`), `2` (high, `>= 50`). -/
def severityModel (score : Nat) : Nat :=
  if 50 ≤ score then 2 else if 25 ≤ score then 1 else 0

/-- Overflow-free bounded sum `min(a + b, cap)`. -/
def satAddCapModel (a b cap : Nat) : Nat :=
  Nat.min (a + b) cap

/-- Coverage-honest CLI exit code model:
`1` = high finding, `3` = incomplete coverage, `4` = baseline drift, `0` = clean.
Never returns `2` (reserved for CLI usage / invalid baseline errors). -/
def auditExitModel (high drift incomplete : Nat) : Nat :=
  if 0 < high then 1
  else if 0 < incomplete then 3
  else if 0 < drift then 4
  else 0

/-- Cross-source entity signal correlation masked to the 8 defined signal bits. -/
def correlateModel (launch proc tcc : Nat) : Nat :=
  Nat.land (Nat.lor (Nat.lor launch proc) tcc) 255

/-! # Total-Correctness Behavioral Specifications for All 6 Exported Functions -/

noncomputable def exactReturnV2 (p : Program) (defId : DefId)
    (args : List Val) (cm : CallerMemory) (expected : Nat) : Prop :=
  let entry := entryProgForBody p defId
  let q : Query := { args := args, callerMem := cm }
  let out := retU32 expected cm
  SatisfiesPostV2 entry q (fun o => o = out) ∧
    (¬ DivergesV2 entry q) ∧
    BehaviorV2 entry q out

noncomputable def riskScoreBehavior (p : Program) : Prop :=
  ∀ (u k pr n : Bool) (cm : CallerMemory),
    validCallerMemory cm = true →
    exactReturnV2 p 0 [.bool u, .bool k, .bool pr, .bool n] cm
      (riskScoreModel u k pr n)

noncomputable def signalRiskScoreBehavior (p : Program) : Prop :=
  ∀ (s : Nat) (cm : CallerMemory),
    s < 4294967296 →
    validCallerMemory cm = true →
    exactReturnV2 p 1 [u32Val s] cm (signalScoreModel s)

noncomputable def severityBehavior (p : Program) : Prop :=
  ∀ (score : Nat) (cm : CallerMemory),
    score < 4294967296 →
    validCallerMemory cm = true →
    exactReturnV2 p 2 [u32Val score] cm (severityModel score)

noncomputable def satAddCapBehavior (p : Program) : Prop :=
  ∀ (a b cap : Nat) (cm : CallerMemory),
    a < 4294967296 →
    b < 4294967296 →
    cap < 4294967296 →
    validCallerMemory cm = true →
    exactReturnV2 p 3 [u32Val a, u32Val b, u32Val cap] cm
      (satAddCapModel a b cap)

noncomputable def auditExitCodeBehavior (p : Program) : Prop :=
  ∀ (high drift incomplete : Nat) (cm : CallerMemory),
    high < 4294967296 →
    drift < 4294967296 →
    incomplete < 4294967296 →
    validCallerMemory cm = true →
    exactReturnV2 p 4 [u32Val high, u32Val drift, u32Val incomplete] cm
      (auditExitModel high drift incomplete)

noncomputable def correlateSignalsBehavior (p : Program) : Prop :=
  ∀ (launch proc tcc : Nat) (cm : CallerMemory),
    launch < 4294967296 →
    proc < 4294967296 →
    tcc < 4294967296 →
    validCallerMemory cm = true →
    exactReturnV2 p 5 [u32Val launch, u32Val proc, u32Val tcc] cm
      (correlateModel launch proc tcc)

/-! # Security Policy Invariants (Non-Vacuous, Anti-Echo Guarantees) -/

/-- All algebraic and defensive-security policy invariants guaranteed by the
verified `mac-watchdog-kernel` models. -/
def policyInvariants : Prop :=
  -- 1. Core benign-app non-high invariant (Zoom/Dropbox/Tailscale never HIGH without unusual path)
  (∀ k pr n, riskScoreModel false k pr n ≤ 45 ∧ severityModel (riskScoreModel false k pr n) < 2) ∧
  -- 2. Core unusual-path high & bounded invariant
  (∀ k pr n, 50 ≤ riskScoreModel true k pr n ∧ riskScoreModel true k pr n ≤ 95 ∧
    severityModel (riskScoreModel true k pr n) = 2) ∧
  -- 3. Two-Signal Policy: no single signal bit alone ever triggers HIGH
  (∀ b, b < 8 → signalScoreModel (Nat.pow 2 b) ≤ 40 ∧
    severityModel (signalScoreModel (Nat.pow 2 b)) < 2) ∧
  -- 4. Two-Signal Policy: weak/benign-capable signals alone (bits 0..3 clear) never trigger HIGH
  (∀ s, s.testBit 0 = false → s.testBit 1 = false → s.testBit 2 = false → s.testBit 3 = false →
    signalScoreModel s ≤ 45 ∧ severityModel (signalScoreModel s) < 2) ∧
  -- 5. Two-Signal Policy: any strong forensic signal + any operational signal triggers HIGH
  (∀ s, (s.testBit 0 = true ∨ s.testBit 1 = true ∨ s.testBit 2 = true ∨ s.testBit 3 = true) →
    (s.testBit 4 = true ∨ s.testBit 5 = true ∨ s.testBit 6 = true) →
    50 ≤ signalScoreModel s ∧ severityModel (signalScoreModel s) = 2) ∧
  -- 6. Tight upper bound (`<= 100`) and non-dead saturation witness (`0xFF -> 100`)
  ((∀ s, signalScoreModel s ≤ 100) ∧ signalScoreModel 255 = 100) ∧
  -- 7. High-bit masking invariance (`signalScoreModel s = signalScoreModel (s % 256)`)
  (∀ s, signalScoreModel s = signalScoreModel (Nat.mod s 256)) ∧
  -- 8. Universal monotonicity and upper bound of `severity`
  ((∀ a b, a ≤ b → severityModel a ≤ severityModel b) ∧ (∀ x, severityModel x ≤ 2)) ∧
  -- 9. `saturating_add_cap` commutativity and cap bound
  (∀ a b cap, satAddCapModel a b cap = satAddCapModel b a cap ∧ satAddCapModel a b cap ≤ cap) ∧
  -- 10. Coverage Honesty / No-False-Clean invariant (`incomplete > 0 => exit != 0`)
  (∀ h d inc, 0 < inc → auditExitModel h d inc ≠ 0) ∧
  -- 11. High-finding dominance (`high > 0 => exit = 1`)
  (∀ h d inc, 0 < h → auditExitModel h d inc = 1) ∧
  -- 12. CLI usage-code disjointness (`exit != 2`) and Clean-Iff
  ((∀ h d inc, auditExitModel h d inc ≠ 2) ∧
    (∀ h d inc, auditExitModel h d inc = 0 ↔ (h = 0 ∧ d = 0 ∧ inc = 0))) ∧
  -- 13. End-to-end correlated entity policy: benign meeting app is Medium (1);
  --     compromised unusual-path entity is High (2), and correlation is bounded < 256.
  ((∀ l pr t, correlateModel l pr t < 256) ∧
    severityModel (signalScoreModel (correlateModel 16 64 32)) = 1 ∧
    severityModel (signalScoreModel (correlateModel 17 64 32)) = 2)

/-- Complete crate-level specification for `mac-watchdog-kernel`:
- `safety`: all 6 exported functions are safe (`isUnsafe = false`), requiring no
  caller preconditions (`True`).
- `property`: total correctness of all 6 captured MIR bodies over their full
  input domains (`bool^4`, `u32`, `u32`, `u32^3`, `u32^3`, `u32^3`) + all 13
  security policy invariants. -/
noncomputable def crateProperty (p : Program) : Prop :=
  riskScoreBehavior p ∧
  signalRiskScoreBehavior p ∧
  severityBehavior p ∧
  satAddCapBehavior p ∧
  auditExitCodeBehavior p ∧
  correlateSignalsBehavior p ∧
  policyInvariants

noncomputable def specs : SpecsV2 where
  safety := fun _ _ => True
  property := crateProperty

end Spec

end
