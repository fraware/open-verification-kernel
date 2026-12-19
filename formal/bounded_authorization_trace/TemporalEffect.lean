import BoundedAuthorizationTrace

/-!
# An explicit temporal authorization/commit calculus

A capability signature is represented by a Bool that the trusted cryptographic
verifier must establish independently. The state models current active issuer
keys, revoked IDs, consumed IDs and persisted effects. Each commit or
administrative revoke/deactivate action is ONE atomic transition.

Theorems are about this finite-specification state machine. They do NOT prove
Ed25519 implementation security, SQLite serializability, a trusted clock, real
FastAPI/CPython execution, OS isolation or correspondence to OVK Assurance IR.
-/

namespace BoundedAuthorizationTrace.TemporalEffect

/-- External cryptography result and static signed context are explicit. -/
structure Capability where
  tenant : Nat
  key : Nat
  nonce : Nat
  issuedAt : Nat
  notBefore : Nat
  expiresAt : Nat
  signatureValid : Bool
  contextValid : Bool
  deriving Repr, DecidableEq

/-- Abstract state of one complete transactional effect authority. -/
structure State where
  keyActive : Nat → Bool
  revoked : Nat → Bool
  consumed : Nat → Bool
  effects : List (Nat × Nat)

/--
Current authority decision: verified signature/context; active issuer; no
revocation or reuse; time validity; exact tenant binding.
-/
def authorized (state : State) (cap : Capability)
    (now requestedTenant : Nat) : Bool :=
  cap.signatureValid &&
  cap.contextValid &&
  state.keyActive cap.key &&
  !(state.revoked cap.nonce) &&
  !(state.consumed cap.nonce) &&
  decide (cap.issuedAt ≤ cap.notBefore) &&
  decide (cap.notBefore ≤ now) &&
  decide (now < cap.expiresAt) &&
  decide (cap.expiresAt - cap.issuedAt ≤ 120) &&
  decide (cap.tenant = requestedTenant)

/--
One atomic transition. The event and one-time consumption are updated
together after re-evaluating the whole authorization predicate.
-/
def commit (state : State) (cap : Capability)
    (now requestedTenant : Nat) : Option State :=
  if authorized state cap now requestedTenant then
    some {
      state with
      consumed := fun id => if id == cap.nonce then true else state.consumed id
      effects := state.effects ++ [(cap.tenant, cap.nonce)]
    }
  else none

/-- An independently serialized administrative token revocation. -/
def revoke (state : State) (nonce : Nat) : State :=
  { state with revoked := fun id => (id == nonce) || state.revoked id }

/-- An independently serialized issuer-key deactivation. -/
def deactivate (state : State) (key : Nat) : State :=
  { state with keyActive := fun id => if id == key then false else state.keyActive id }

/--
A successful modeled persistent effect transition entails that the entire
authorization predicate was true at its linearization point.
-/
theorem committed_implies_authorized
    {state after : State} {cap : Capability}
    {now requested : Nat}
    (h : commit state cap now requested = some after) :
    authorized state cap now requested = true := by
  by_cases eligible : authorized state cap now requested = true
  · exact eligible
  · simp [commit, eligible] at h

/-- Refusal creates no modeled effect transition. -/
theorem refused_has_no_successor
    {state : State} {cap : Capability} {now requested : Nat}
    (h : authorized state cap now requested = false) :
    commit state cap now requested = none := by
  simp [commit, h]

/-- Revoking a token before commit prevents its next effect. -/
theorem revoke_before_dispatch
    (state : State) (cap : Capability) (now requested : Nat) :
    commit (revoke state cap.nonce) cap now requested = none := by
  simp [commit, authorized, revoke]

/-- Revoking a signing key before commit prevents another effect from it. -/
theorem deactivate_before_dispatch
    (state : State) (cap : Capability) (now requested : Nat) :
    commit (deactivate state cap.key) cap now requested = none := by
  simp [commit, authorized, deactivate]

/-- An already-consumed capability never commits another modeled effect. -/
theorem consumed_before_dispatch
    (state : State) (cap : Capability) (now requested : Nat)
    (h : state.consumed cap.nonce = true) :
    commit state cap now requested = none := by
  simp [commit, authorized, h]

/-- A successful atomic commit sets the exact nonce to consumed. -/
theorem successful_commit_marks_consumed
    {state after : State} {cap : Capability} {now requested : Nat}
    (h : commit state cap now requested = some after) :
    after.consumed cap.nonce = true := by
  unfold commit at h
  split at h
  · cases h
    simp
  · cases h

/-- Replay is excluded after a successful modeled commit. -/
theorem no_replay_after_commit
    {state after : State} {cap : Capability} {now requested : Nat}
    (h : commit state cap now requested = some after)
    (later alternateTenant : Nat) :
    commit after cap later alternateTenant = none := by
  exact consumed_before_dispatch after cap later alternateTenant
    (successful_commit_marks_consumed h)

/-- Every successful modeled commit appends exactly one protected event. -/
theorem successful_commit_appends_event
    {state after : State} {cap : Capability} {now requested : Nat}
    (h : commit state cap now requested = some after) :
    after.effects = state.effects ++ [(cap.tenant, cap.nonce)] := by
  unfold commit at h
  split at h
  · cases h
    rfl
  · cases h

/-- A negative signature outcome prevents the modeled effect. -/
theorem invalid_signature_blocks
    (state : State) (cap : Capability)
    (now requested : Nat)
    (h : cap.signatureValid = false) :
    commit state cap now requested = none := by
  simp [commit, authorized, h]

/-- A post-commit revocation does not erase the existing effect history. -/
theorem revoke_does_not_remove_history
    (state : State) (nonce : Nat) :
    (revoke state nonce).effects = state.effects := by
  rfl

end BoundedAuthorizationTrace.TemporalEffect
